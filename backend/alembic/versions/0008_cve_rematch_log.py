# alembic/versions/0008_cve_rematch_log.py
"""Add cve_rematch_logs audit table

Revision ID: 0008_cve_rematch_log
Revises: 0007_patch_tuesday
Create Date: 2026-10-21
"""
from alembic import op

revision = '0008_cve_rematch_log'
down_revision = '0007_patch_tuesday'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS cve_rematch_logs (
            id              VARCHAR(36)  PRIMARY KEY,
            cve_id          VARCHAR(36)  NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
            triggered_by    VARCHAR(255) NOT NULL,
            triggered_at    TIMESTAMP    NOT NULL DEFAULT NOW(),
            client_id       VARCHAR(36)  REFERENCES clients(id) ON DELETE SET NULL,
            client_name     VARCHAR(255),
            asset_names     JSONB,
            match_mode      VARCHAR(20)  NOT NULL DEFAULT 'direct',
            alerts_created  INTEGER      NOT NULL DEFAULT 0,
            alerts_skipped  INTEGER      NOT NULL DEFAULT 0,
            result_summary  JSONB
        )
    """)
    op.execute("CREATE INDEX IF NOT EXISTS ix_cve_rematch_cve_id      ON cve_rematch_logs (cve_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_cve_rematch_triggered_at ON cve_rematch_logs (triggered_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_cve_rematch_triggered_at")
    op.execute("DROP INDEX IF EXISTS ix_cve_rematch_cve_id")
    op.execute("DROP TABLE IF EXISTS cve_rematch_logs")
