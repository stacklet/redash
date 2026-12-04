# private npm configuration - available within stacklet org
pkg_domain := "stacklet"
pkg_repo := "stacklet.client.ui"
pkg_owner := "653993915282"
pkg_region := "us-east-1"

_:
	@just --list --unsorted

install: backend-install frontend-install

backend-install:
	uv sync --group dev

frontend-install:
	pnpm install --frozen-lockfile

# Run backend tests locally using CI configuration
backend-test *flags="tests/":
	#!/usr/bin/env bash
	set -euo pipefail

	export COMPOSE_FILE=.ci/compose.ci.yaml
	export COMPOSE_PROJECT_NAME=redash
	export COMPOSE_DOCKER_CLI_BUILD=1
	export DOCKER_BUILDKIT=1

	echo "Building Docker images..."
	docker compose build --build-arg install_groups="main,all_ds,dev" --build-arg skip_frontend_build=true

	echo "Starting services..."
	docker compose up -d
	sleep 10

	echo "Creating test database and schema..."
	docker compose exec postgres psql -U postgres -c "CREATE DATABASE tests;" 2>/dev/null || echo "Database 'tests' already exists"
	docker compose exec postgres psql -U postgres -c "CREATE SCHEMA IF NOT EXISTS redash;" tests
	docker compose exec postgres psql -U postgres -c "CREATE ROLE limited_visibility NOLOGIN" 2>/dev/null || echo "Role 'limited_visibility' already exists"

	echo "Running tests..."
	docker compose run --rm redash tests --junitxml=junit.xml --cov-report=xml --cov=redash --cov-config=.coveragerc {{ flags }}

	echo "Cleaning up..."
	docker compose down -v

cleanup-backend-test:
	#!/usr/bin/env bash
	set -euo pipefail

	export COMPOSE_FILE=.ci/compose.ci.yaml
	export COMPOSE_PROJECT_NAME=redash
	export COMPOSE_DOCKER_CLI_BUILD=1
	export DOCKER_BUILDKIT=1

	echo "Cleaning up..."
	docker compose down -v

# Run frontend unit tests
frontend-test:
	@echo "Running frontend unit tests..."
	pnpm run test
	@echo ""
	@echo "Running viz-lib tests..."
	pnpm --filter @redash/viz test
	@echo ""
	@echo "✓ All frontend tests passed!"

# Run frontend e2e tests
# ⚠️ these are big and slow and can easily take over 10 minutes to run on a modern laptop and ~45
#    minutes in Github CI.
e2e-test: cleanup-e2e-test
	#!/usr/bin/env bash
	set -euo pipefail

	export COMPOSE_FILE=.ci/compose.cypress.yaml
	export COMPOSE_PROJECT_NAME=cypress
	export COMPOSE_DOCKER_CLI_BUILD=1
	export DOCKER_BUILDKIT=1
	# Passed as an environment secret: bake refuses file secrets outside the
	# repo, and Compose does not grant it fs.read for them.
	NPMRC=$(< ~/.npmrc)
	export NPMRC

	echo "Building Cypress environment..."
	pnpm run cypress build

	echo "Starting database services..."
	docker compose up -d postgres redis
	sleep 5

	echo "Creating limited_visibility role..."
	docker compose exec postgres psql -U postgres -c "CREATE ROLE limited_visibility NOLOGIN" 2>/dev/null || echo "Role already exists"

	echo "Configuring database search_path for schema support..."
	docker compose exec postgres psql -U postgres -d postgres -c "ALTER DATABASE postgres SET search_path TO redash,public"

	echo "Starting Redash server..."
	pnpm run cypress start -- --skip-db-seed

	echo "Seeding database..."
	docker compose run --rm cypress pnpm run cypress db-seed

	echo "Running Cypress tests..."
	pnpm run cypress run-ci

	echo "Cleaning up..."
	docker compose down -v

cleanup-e2e-test:
	#!/usr/bin/env bash
	set -euo pipefail

	export COMPOSE_FILE=.ci/compose.cypress.yaml
	export COMPOSE_PROJECT_NAME=cypress
	export COMPOSE_DOCKER_CLI_BUILD=1
	export DOCKER_BUILDKIT=1

	echo "Cleaning up..."
	docker compose down -v

# Writes the CodeArtifact registry and token to ~/.npmrc, which pnpm reads and the
# Docker builds take as the npmrc secret
pkg-login:
	aws codeartifact login \
		--tool npm \
		--domain {{pkg_domain}} \
		--domain-owner {{pkg_owner}} \
		--repository {{pkg_repo}} \
		--region {{pkg_region}}
