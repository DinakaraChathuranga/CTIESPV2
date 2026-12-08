"""Global match exclusion keywords (seeded with the Microsoft guardrail)

Revision ID: 0013_match_exclusions
Revises: 0012_cve_ai_screening
Create Date: 2026-12-08
"""
from alembic import op

revision = "0013_match_exclusions"
down_revision = "0012_cve_ai_screening"
branch_labels = None
depends_on = None

# Same products the auto-pipeline guardrail holds for manual review
# (Windows / Microsoft Office / Edge), widened to every Microsoft product.
SEED = [
    ("microsoft", "All Microsoft products (handled by Patch Tuesday)"),
    ("windows", "Windows OS (auto-pipeline guardrail)"),
    ("win32", "Windows (auto-pipeline guardrail)"),
    ("win64", "Windows (auto-pipeline guardrail)"),
    ("win10", "Windows (auto-pipeline guardrail)"),
    ("win11", "Windows (auto-pipeline guardrail)"),
    ("ms office", "Microsoft Office (auto-pipeline guardrail)"),
]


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
    for kw, note in SEED:
        op.execute(
            "INSERT INTO match_exclusions (id, keyword, note, enabled, created_by) "
            f"VALUES (md5(random()::text || clock_timestamp()::text)::uuid::text, '{kw}', '{note}', true, 'migration') "
            "ON CONFLICT (keyword) DO NOTHING"
        )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS match_exclusions")
