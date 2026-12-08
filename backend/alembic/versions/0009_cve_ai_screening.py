"""Scheduled AI screening columns on cves

Revision ID: 0009_cve_ai_screening
Revises: 0008_report_schedules
Create Date: 2026-12-08
"""
from alembic import op

revision = "0009_cve_ai_screening"
down_revision = "0008_report_schedules"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE cves ADD COLUMN IF NOT EXISTS ai_screened_at TIMESTAMP WITHOUT TIME ZONE")
    op.execute("ALTER TABLE cves ADD COLUMN IF NOT EXISTS ai_screen_attempts INTEGER NOT NULL DEFAULT 0")
    op.execute("ALTER TABLE cves ADD COLUMN IF NOT EXISTS ai_screen_model VARCHAR(100)")
    op.execute("ALTER TABLE cves ADD COLUMN IF NOT EXISTS ai_screen_result JSON")
    op.execute("CREATE INDEX IF NOT EXISTS ix_cves_ai_screened_at ON cves (ai_screened_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_cves_ai_screened_at")
    for col in ("ai_screen_result", "ai_screen_model", "ai_screen_attempts", "ai_screened_at"):
        op.execute(f"ALTER TABLE cves DROP COLUMN IF EXISTS {col}")
