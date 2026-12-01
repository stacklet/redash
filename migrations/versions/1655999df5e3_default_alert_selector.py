"""set default alert selector

Revision ID: 1655999df5e3
Revises: 771feda96f1c
Create Date: 2025-07-09 14:44:00

"""

from alembic import op

# revision identifiers, used by Alembic.
revision = '1655999df5e3'
down_revision = '771feda96f1c'
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
    UPDATE alerts
    SET options = jsonb_set(options, '{selector}', '"first"')
    WHERE options->>'selector' IS NULL;
    """)

def downgrade():
    pass
