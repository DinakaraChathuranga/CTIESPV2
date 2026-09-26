# alembic/versions/0006_asset_excluded.py
"""Add excluded flag to client_assets

Revision ID: 0006_asset_excluded
Revises: 0005_alert_batch
Create Date: 2026-09-26
"""
from alembic import op

revision = '0006_asset_excluded'
down_revision = '0005_alert_batch'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE client_assets "
        "ADD COLUMN IF NOT EXISTS excluded BOOLEAN NOT NULL DEFAULT FALSE"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE client_assets DROP COLUMN IF EXISTS excluded")
