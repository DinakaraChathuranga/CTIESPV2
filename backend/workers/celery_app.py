# workers/celery_app.py
from celery import Celery
from celery.schedules import crontab
from core.config import settings
import logging

logger = logging.getLogger(__name__)

app = Celery(
    "cti_platform",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=["workers.tasks"],
)

app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    # The worker consumes cti_feeds,reports,default. Without this, tasks that
    # have no explicit route (embed_assets_task, rematch_all_cves_task) went to
    # Celery's built-in "celery" queue, which nothing consumes, and never ran.
    task_default_queue="default",
    task_routes={
        "workers.tasks.poll_nvd_task":   {"queue": "cti_feeds"},
        "workers.tasks.poll_cisa_task":  {"queue": "cti_feeds"},
        "workers.tasks.poll_rss_task":   {"queue": "cti_feeds"},
        "workers.tasks.poll_epss_task":  {"queue": "cti_feeds"},
        "workers.tasks.generate_report_task": {"queue": "reports"},
        "workers.tasks.auto_process_alert_task": {"queue": "default"},
        "workers.tasks.dispatch_report_schedules_task": {"queue": "default"},
        "workers.tasks.ai_screen_cves_task": {"queue": "default"},
    },
    beat_schedule={
        "poll-nvd-every-6h": {
            "task": "workers.tasks.poll_nvd_task",
            "schedule": crontab(minute=0, hour="*/6"),
        },
        "poll-cisa-every-6h": {
            "task": "workers.tasks.poll_cisa_task",
            "schedule": crontab(minute=30, hour="*/6"),
        },
        "poll-rss-every-30m": {
            "task": "workers.tasks.poll_rss_task",
            "schedule": crontab(minute="*/30"),
        },
        "poll-epss-daily": {
            "task": "workers.tasks.poll_epss_task",
            "schedule": crontab(minute=0, hour=4),
        },
        "embed-assets-daily": {
            "task": "workers.tasks.embed_assets_task",
            "schedule": crontab(minute=0, hour=3),
        },
        # Cheap-model AI screening of newly ingested CVEs vs client assets.
        "ai-screen-new-cves": {
            "task": "workers.tasks.ai_screen_cves_task",
            "schedule": crontab(minute=15, hour=f"*/{max(1, settings.AI_SCREEN_INTERVAL_HOURS)}"),
        },
        # Custom Report Scheduler: sends any schedule whose next run is due.
        "dispatch-report-schedules": {
            "task": "workers.tasks.dispatch_report_schedules_task",
            "schedule": crontab(minute="*/5"),
        },

    },
)
