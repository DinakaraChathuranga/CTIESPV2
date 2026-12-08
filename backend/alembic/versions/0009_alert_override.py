# alembic/versions/0009_alert_override.py
"""Add analyst override audit fields to alerts

Revision ID: 0009_alert_override
Revises: 0008_cve_rematch_log
Create Date: 2026-10-27
"""
from alembic import op

revision = '0009_alert_override'
down_revision = '0008_cve_rematch_log'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS overridden_by   VARCHAR(255)")
    op.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS overridden_at   TIMESTAMP")
    op.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS override_reason TEXT")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_alert_overridden_at "
        "ON alerts (overridden_at) WHERE overridden_at IS NOT NULL"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_alert_overridden_at")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS override_reason")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS overridden_at")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS overridden_by")
