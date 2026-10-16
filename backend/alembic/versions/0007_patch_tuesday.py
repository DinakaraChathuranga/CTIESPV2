# alembic/versions/0007_patch_tuesday.py
"""Add patch_tuesday_sends log table

Revision ID: 0007_patch_tuesday
Revises: 0006_asset_excluded
Create Date: 2026-10-16
"""
from alembic import op

revision = '0007_patch_tuesday'
down_revision = '0006_asset_excluded'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS patch_tuesday_sends (
            id              VARCHAR(36)  PRIMARY KEY,
            sent_at         TIMESTAMP    NOT NULL DEFAULT NOW(),
            subject         VARCHAR(500) NOT NULL,
            client_id       VARCHAR(36)  REFERENCES clients(id) ON DELETE SET NULL,
            client_name     VARCHAR(255) NOT NULL,
            recipient_email VARCHAR(500) NOT NULL,
            success         BOOLEAN      NOT NULL DEFAULT FALSE,
            error_detail    TEXT,
            triggered_by    VARCHAR(255) NOT NULL,
            is_test         BOOLEAN      NOT NULL DEFAULT FALSE
        )
    """)
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_pt_sends_sent_at ON patch_tuesday_sends (sent_at)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_pt_sends_sent_at")
    op.execute("DROP TABLE IF EXISTS patch_tuesday_sends")
