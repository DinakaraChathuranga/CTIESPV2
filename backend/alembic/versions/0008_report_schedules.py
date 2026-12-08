"""Custom report scheduler tables

Revision ID: 0008_report_schedules
Revises: 0007_fk_cascade
Create Date: 2026-12-08
"""
from alembic import op

revision = "0008_report_schedules"
down_revision = "0007_fk_cascade"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # IF NOT EXISTS: the app's startup create_all may already have created them.
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS report_schedules (
            id VARCHAR(36) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            description TEXT,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            frequency VARCHAR(20) NOT NULL DEFAULT 'weekly',
            days_of_week JSON,
            day_of_month INTEGER,
            run_dates JSON,
            time_of_day VARCHAR(5) NOT NULL DEFAULT '08:00',
            timezone VARCHAR(64) NOT NULL DEFAULT 'UTC',
            lookback_days INTEGER NOT NULL DEFAULT 7,
            content VARCHAR(30) NOT NULL DEFAULT 'sent_reports',
            client_ids JSON,
            min_severity VARCHAR(20),
            send_when_empty BOOLEAN NOT NULL DEFAULT TRUE,
            recipients JSON NOT NULL,
            cc JSON,
            created_by VARCHAR(255),
            created_at TIMESTAMP WITHOUT TIME ZONE,
            updated_at TIMESTAMP WITHOUT TIME ZONE,
            next_run_at TIMESTAMP WITHOUT TIME ZONE,
            last_run_at TIMESTAMP WITHOUT TIME ZONE,
            last_status VARCHAR(20),
            last_error TEXT
        )
        """
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_report_schedules_next_run_at ON report_schedules (next_run_at)")
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS report_schedule_runs (
            id VARCHAR(36) PRIMARY KEY,
            schedule_id VARCHAR(36) NOT NULL REFERENCES report_schedules(id) ON DELETE CASCADE,
            started_at TIMESTAMP WITHOUT TIME ZONE,
            finished_at TIMESTAMP WITHOUT TIME ZONE,
            period_start TIMESTAMP WITHOUT TIME ZONE,
            period_end TIMESTAMP WITHOUT TIME ZONE,
            status VARCHAR(20),
            is_test BOOLEAN,
            triggered_by VARCHAR(255),
            recipients JSON,
            item_count INTEGER,
            error TEXT
        )
        """
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_report_schedule_runs_schedule_id ON report_schedule_runs (schedule_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_report_schedule_runs_started_at ON report_schedule_runs (started_at)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS report_schedule_runs")
    op.execute("DROP TABLE IF EXISTS report_schedules")
