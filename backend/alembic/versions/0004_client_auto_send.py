"""Add auto_send flag to clients table

Revision ID: 0004_client_auto_send
Revises: 0003_alert_ai_fields
Create Date: 2026-09-26 00:00:00
"""
from typing import Sequence, Union
from alembic import op

revision: str = "0004_client_auto_send"
down_revision: Union[str, None] = "0003_alert_ai_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE clients ADD COLUMN IF NOT EXISTS auto_send BOOLEAN NOT NULL DEFAULT FALSE"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE clients DROP COLUMN IF EXISTS auto_send")
