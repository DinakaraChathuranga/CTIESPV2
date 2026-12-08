"""Global match exclusion keywords (starts empty; managed in the UI)

Revision ID: 0013_match_exclusions
Revises: 0012_cve_ai_screening
Create Date: 2026-12-08
"""
from alembic import op

revision = "0013_match_exclusions"
down_revision = "0012_cve_ai_screening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS match_exclusions (
            id VARCHAR(36) PRIMARY KEY,
            keyword VARCHAR(255) NOT NULL UNIQUE,
            note TEXT,
            enabled BOOLEAN NOT NULL DEFAULT true,
            created_by VARCHAR(255),
            created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT (now() at time zone 'utc')
        )
    """)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS match_exclusions")
