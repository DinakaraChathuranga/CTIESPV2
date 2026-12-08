"""Make sure every client/CVE/alert foreign key cascades on delete

Deleting a client (or CVE) relies on PostgreSQL removing the dependent
alerts and reports. Databases created by older code paths may carry these
foreign keys without ON DELETE CASCADE, which blocks the delete. This
migration recreates any such constraint with ON DELETE CASCADE. It is
idempotent: constraints that already cascade are left untouched.

Revision ID: 0007_fk_cascade
Revises: 0006_asset_excluded
Create Date: 2026-12-08
"""
from alembic import op
import sqlalchemy as sa

revision = "0007_fk_cascade"
down_revision = "0006_asset_excluded"
branch_labels = None
depends_on = None

# (table, column, referenced table)
FKS = [
    ("client_assets", "client_id", "clients"),
    ("alerts", "client_id", "clients"),
    ("alerts", "cve_id", "cves"),
    ("reports", "client_id", "clients"),
    ("reports", "cve_id", "cves"),
    ("reports", "alert_id", "alerts"),
]

_FIND = sa.text(
    """
    SELECT con.conname, con.confdeltype
    FROM pg_constraint con
    JOIN pg_class rel  ON rel.oid = con.conrelid
    JOIN pg_class frel ON frel.oid = con.confrelid
    JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = ANY (con.conkey)
    WHERE con.contype = 'f'
      AND rel.relname = :table
      AND frel.relname = :ref
      AND att.attname = :column
    """
)


def upgrade() -> None:
    bind = op.get_bind()
    for table, column, ref in FKS:
        rows = bind.execute(_FIND, {"table": table, "column": column, "ref": ref}).fetchall()
        if rows and all(r.confdeltype == "c" for r in rows):
            continue  # already ON DELETE CASCADE
        for r in rows:
            op.execute(f'ALTER TABLE {table} DROP CONSTRAINT IF EXISTS "{r.conname}"')
        # Remove orphans that would make the new constraint fail to validate.
        op.execute(
            f"DELETE FROM {table} t WHERE t.{column} IS NOT NULL "
            f"AND NOT EXISTS (SELECT 1 FROM {ref} r WHERE r.id = t.{column})"
        )
        op.execute(
            f"ALTER TABLE {table} ADD CONSTRAINT {table}_{column}_fkey "
            f"FOREIGN KEY ({column}) REFERENCES {ref}(id) ON DELETE CASCADE"
        )


def downgrade() -> None:
    # Cascading deletes are the intended behaviour; nothing to undo.
    pass
