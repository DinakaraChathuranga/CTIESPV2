"""Add batch_id and batch_label to alerts for Patch Tuesday noise control

Revision ID: 0005_alert_batch
Revises: 0004_client_auto_send
Create Date: 2026-09-26 00:00:00
"""
from typing import Sequence, Union
from alembic import op

revision: str = "0005_alert_batch"
down_revision: Union[str, None] = "0004_client_auto_send"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS batch_id VARCHAR(36)")
    op.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS batch_label VARCHAR(100)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_alert_batch_id ON alerts(batch_id)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_alert_batch_id")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS batch_label")
    op.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS batch_id")
