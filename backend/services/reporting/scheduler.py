"""
Custom Report Scheduler.

Builds a periodic summary (HTML email body + CSV attachment) of the CTI
advisories that were shared with clients, or of all alerts raised, over a
lookback window, and emails it to a recipient list.

Scheduling model
----------------
Every schedule stores ``next_run_at`` (naive UTC). A Celery beat job
(``dispatch_report_schedules_task``, every 5 minutes) picks up enabled
schedules whose ``next_run_at`` is due, advances ``next_run_at`` *before*
sending (so a crash or a second worker can never send the same run twice),
then sends. Times of day are interpreted in the schedule's own time zone.
"""
from __future__ import annotations

import calendar
import csv
import io
import logging
from datetime import date, datetime, time, timedelta, timezone as dt_timezone
from html import escape
from typing import Iterable, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import SEVERITY_RANK
from models import db_models as M

logger = logging.getLogger(__name__)

FREQUENCIES = ("daily", "weekly", "monthly", "dates")
CONTENT_TYPES = ("sent_reports", "alerts")
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


# ─── Time zone helpers ────────────────────────────────────────────────────────

def get_tz(name: Optional[str]):
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name or "UTC")
    except Exception:
        logger.warning("Unknown time zone %r, falling back to UTC", name)
        return dt_timezone.utc


def is_valid_tz(name: str) -> bool:
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(name)
        return True
    except Exception:
        return False


def _to_utc_naive(local_dt: datetime) -> datetime:
    return local_dt.astimezone(dt_timezone.utc).replace(tzinfo=None)


def _parse_hhmm(value: str) -> time:
    h, m = (value or "08:00").split(":")
    return time(int(h), int(m))


# ─── Next-run computation (pure, unit-tested) ─────────────────────────────────

def compute_next_run(
    *,
    frequency: str,
    time_of_day: str,
    tz_name: str,
    after: datetime,
    days_of_week: Optional[Iterable[int]] = None,
    day_of_month: Optional[int] = None,
    run_dates: Optional[Iterable[str]] = None,
) -> Optional[datetime]:
    """
    Return the first run time strictly after ``after`` (naive UTC), as naive UTC.
    Returns None when nothing is left to run (e.g. all chosen dates are past).
    """
    tz = get_tz(tz_name)
    at = _parse_hhmm(time_of_day)
    after_local = after.replace(tzinfo=dt_timezone.utc).astimezone(tz)

    def candidate(d: date) -> datetime:
        return datetime.combine(d, at, tzinfo=tz)

    if frequency == "dates":
        future = []
        for s in run_dates or []:
            try:
                c = candidate(date.fromisoformat(str(s)[:10]))
            except ValueError:
                continue
            if c > after_local:
                future.append(c)
        return _to_utc_naive(min(future)) if future else None

    start = after_local.date()
    # Look ahead far enough to cover any monthly schedule (incl. day 31).
    for offset in range(0, 400):
        d = start + timedelta(days=offset)
        if frequency == "daily":
            ok = True
        elif frequency == "weekly":
            ok = d.weekday() in set(days_of_week or [0])
        elif frequency == "monthly":
            want = int(day_of_month or 1)
            last = calendar.monthrange(d.year, d.month)[1]
            ok = d.day == min(want, last)
        else:
            raise ValueError(f"Unknown frequency: {frequency}")
        if ok:
            c = candidate(d)
            if c > after_local:
                return _to_utc_naive(c)
    return None


def next_run_for(schedule: M.ReportSchedule, after: datetime) -> Optional[datetime]:
    return compute_next_run(
        frequency=schedule.frequency,
        time_of_day=schedule.time_of_day,
        tz_name=schedule.timezone,
        after=after,
        days_of_week=schedule.days_of_week,
        day_of_month=schedule.day_of_month,
        run_dates=schedule.run_dates,
    )


def describe_schedule(s: M.ReportSchedule) -> str:
    at = f"{s.time_of_day} ({s.timezone})"
    if s.frequency == "daily":
        return f"Every day at {at}"
    if s.frequency == "weekly":
        days = ", ".join(WEEKDAYS[d] for d in sorted(s.days_of_week or [0]) if 0 <= d <= 6)
        return f"Every {days} at {at}"
    if s.frequency == "monthly":
        return f"Monthly on day {s.day_of_month or 1} at {at}"
    return f"On {', '.join(sorted(s.run_dates or []))} at {at}"


# ─── Data collection ──────────────────────────────────────────────────────────

def _sev_allowed(severity: Optional[str], min_severity: Optional[str]) -> bool:
    if not min_severity:
        return True
    return SEVERITY_RANK.get((severity or "").upper(), 0) >= SEVERITY_RANK.get(min_severity.upper(), 0)


def _fmt_dt(d: Optional[datetime]) -> str:
    return d.strftime("%Y-%m-%d %H:%M UTC") if d else ""


def _join(v) -> str:
    if isinstance(v, (list, tuple)):
        return "; ".join(str(x) for x in v if x)
    return str(v or "")


async def collect_rows(
    db: AsyncSession,
    *,
    content: str,
    period_start: datetime,
    period_end: datetime,
    client_ids: Optional[List[str]] = None,
    min_severity: Optional[str] = None,
) -> List[dict]:
    """Rows for the CSV/HTML, newest first."""
    rows: List[dict] = []

    if content == "alerts":
        q = (
            select(M.Alert)
            .where(M.Alert.created_at >= period_start, M.Alert.created_at < period_end)
            .order_by(M.Alert.created_at.desc())
        )
        if client_ids:
            q = q.where(M.Alert.client_id.in_(client_ids))
        alerts = (await db.execute(q)).scalars().all()
        alert_ids = [a.id for a in alerts]
        reports = {}
        if alert_ids:
            for r in (await db.execute(select(M.Report).where(M.Report.alert_id.in_(alert_ids)))).scalars():
                reports[r.alert_id] = r
        for a in alerts:
            cve, client, rep = a.cve, a.client, reports.get(a.id)
            if not _sev_allowed(cve.severity if cve else None, min_severity):
                continue
            rows.append({
                "date": a.created_at,
                "client": client.name if client else "",
                "client_email": client.email if client else "",
                "cve_ids": cve.cve_ids if cve else "",
                "title": cve.title if cve else "",
                "severity": (cve.severity if cve else "") or "",
                "cvss": cve.cvss_score if cve else None,
                "kev": bool(cve.is_kev) if cve else False,
                "epss": cve.epss_score if cve else None,
                "matched_assets": _join(a.matched_assets),
                "alert_status": a.status,
                "ai_verdict": a.ai_verdict or "",
                "advisory_number": rep.alert_number if rep else "",
                "advisory_status": rep.status if rep else "",
                "sent_at": rep.sent_at if rep else None,
            })
        return rows

    # sent_reports: advisories actually emailed to clients. Older auto-sent
    # reports have no sent_at, so fall back to generated_at for those.
    sent_time = func.coalesce(M.Report.sent_at, M.Report.generated_at)
    q = (
        select(M.Report)
        .where(M.Report.status == "sent", sent_time >= period_start, sent_time < period_end)
        .order_by(sent_time.desc())
    )
    if client_ids:
        q = q.where(M.Report.client_id.in_(client_ids))
    reports = (await db.execute(q)).scalars().all()
    alerts = {}
    if reports:
        ids = [r.alert_id for r in reports]
        for a in (await db.execute(select(M.Alert).where(M.Alert.id.in_(ids)))).scalars():
            alerts[a.id] = a
    for r in reports:
        cve, client, a = r.cve, r.client, alerts.get(r.alert_id)
        data = r.report_data or {}
        severity = (cve.severity if cve else None) or data.get("severity") or ""
        if not _sev_allowed(severity, min_severity):
            continue
        rows.append({
            "date": r.sent_at or r.generated_at,
            "client": client.name if client else "",
            "client_email": client.email if client else "",
            "cve_ids": (cve.cve_ids if cve else None) or data.get("cve_ids", ""),
            "title": data.get("title") or (cve.title if cve else ""),
            "severity": severity,
            "cvss": cve.cvss_score if cve else None,
            "kev": bool(cve.is_kev) if cve else False,
            "epss": cve.epss_score if cve else None,
            "matched_assets": _join(a.matched_assets if a else []),
            "alert_status": a.status if a else "",
            "ai_verdict": (a.ai_verdict or "") if a else "",
            "advisory_number": r.alert_number,
            "advisory_status": r.status,
            "sent_at": r.sent_at or r.generated_at,
        })

    # Patch Tuesday bulletins are also shared with clients (logged separately).
    if hasattr(M, "PatchTuesdaySend") and not min_severity:
        q = (
            select(M.PatchTuesdaySend)
            .where(
                M.PatchTuesdaySend.success.is_(True),
                M.PatchTuesdaySend.is_test.is_(False),
                M.PatchTuesdaySend.sent_at >= period_start,
                M.PatchTuesdaySend.sent_at < period_end,
            )
        )
        if client_ids:
            q = q.where(M.PatchTuesdaySend.client_id.in_(client_ids))
        for p in (await db.execute(q)).scalars():
            rows.append({
                "date": p.sent_at, "client": p.client_name, "client_email": p.recipient_email,
                "cve_ids": "", "title": p.subject, "severity": "", "cvss": None, "kev": False,
                "epss": None, "matched_assets": "", "alert_status": "",
                "ai_verdict": "", "advisory_number": "Patch Tuesday bulletin",
                "advisory_status": "sent", "sent_at": p.sent_at,
            })
        rows.sort(key=lambda r: r["date"] or datetime.min, reverse=True)
    return rows


async def alert_stats(db: AsyncSession, period_start: datetime, period_end: datetime,
                      client_ids: Optional[List[str]] = None) -> dict:
    q = (
        select(M.Alert.status, func.count(M.Alert.id))
        .where(M.Alert.created_at >= period_start, M.Alert.created_at < period_end)
        .group_by(M.Alert.status)
    )
    if client_ids:
        q = q.where(M.Alert.client_id.in_(client_ids))
    counts = {s: c for s, c in (await db.execute(q)).all()}
    return {
        "raised": sum(counts.values()),
        "pending": counts.get("pending", 0),
        "approved": counts.get("approved", 0),
        "rejected": counts.get("rejected", 0),
    }


# ─── Rendering ────────────────────────────────────────────────────────────────

CSV_COLUMNS = [
    ("date", "Date (UTC)"),
    ("client", "Client"),
    ("client_email", "Client Email"),
    ("advisory_number", "Advisory Number"),
    ("cve_ids", "CVE IDs"),
    ("title", "Title"),
    ("severity", "Severity"),
    ("cvss", "CVSS"),
    ("kev", "CISA KEV"),
    ("epss", "EPSS"),
    ("matched_assets", "Matched Assets"),
    ("alert_status", "Alert Status"),
    ("ai_verdict", "AI Verdict"),
    ("advisory_status", "Advisory Status"),
    ("sent_at", "Sent At (UTC)"),
]


def _csv_safe(value) -> str:
    """Stop spreadsheet formula injection from feed-supplied text."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        return _fmt_dt(value)
    if isinstance(value, bool):
        return "Yes" if value else "No"
    s = str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return s


def build_csv(rows: List[dict]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([label for _, label in CSV_COLUMNS])
    for r in rows:
        w.writerow([_csv_safe(r.get(key)) for key, _ in CSV_COLUMNS])
    # UTF-8 BOM so Excel opens non-ASCII text correctly
    return ("﻿" + buf.getvalue()).encode("utf-8")


SEV_COLORS = {"CRITICAL": "#b91c1c", "HIGH": "#c2410c", "MEDIUM": "#a16207", "LOW": "#15803d"}


def build_html(
    *,
    schedule_name: str,
    content: str,
    period_start: datetime,
    period_end: datetime,
    rows: List[dict],
    stats: dict,
    is_test: bool = False,
    max_rows: int = 50,
) -> str:
    e = escape
    by_sev: dict = {}
    by_client: dict = {}
    for r in rows:
        by_sev[(r["severity"] or "UNKNOWN").upper()] = by_sev.get((r["severity"] or "UNKNOWN").upper(), 0) + 1
        by_client[r["client"] or "—"] = by_client.get(r["client"] or "—", 0) + 1

    what = "CTI advisories shared with clients" if content == "sent_reports" else "CTI alerts raised"
    kpis = [
        ("Advisories sent" if content == "sent_reports" else "Alerts listed", len(rows)),
        ("Clients", len(by_client)),
        ("Critical", by_sev.get("CRITICAL", 0)),
        ("High", by_sev.get("HIGH", 0)),
    ]
    kpi_html = "".join(
        f'<td style="padding:12px;text-align:center;border:1px solid #e5e7eb;">'
        f'<div style="font-size:24px;font-weight:bold;color:#111827;">{v}</div>'
        f'<div style="font-size:11px;color:#6b7280;text-transform:uppercase;">{e(k)}</div></td>'
        for k, v in kpis
    )
    client_rows = "".join(
        f'<tr><td style="padding:6px 10px;border-bottom:1px solid #f1f5f9;">{e(c)}</td>'
        f'<td style="padding:6px 10px;border-bottom:1px solid #f1f5f9;text-align:right;">{n}</td></tr>'
        for c, n in sorted(by_client.items(), key=lambda x: (-x[1], x[0]))
    ) or '<tr><td style="padding:6px 10px;color:#6b7280;" colspan="2">None</td></tr>'

    detail_rows = []
    for r in rows[:max_rows]:
        sev = (r["severity"] or "").upper()
        color = SEV_COLORS.get(sev, "#374151")
        detail_rows.append(
            "<tr>"
            f'<td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;white-space:nowrap;">{e(_fmt_dt(r["date"])[:16])}</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">{e(r["client"])}</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;white-space:nowrap;">{e(r["cve_ids"])}</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">{e((r["title"] or "")[:120])}</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;color:{color};font-weight:bold;">{e(sev)}</td>'
            f'<td style="padding:6px 8px;border-bottom:1px solid #f1f5f9;">'
            f'{e(r["advisory_number"] or r["alert_status"])}</td>'
            "</tr>"
        )
    more = ""
    if len(rows) > max_rows:
        more = f'<p style="color:#6b7280;font-size:12px;">Showing {max_rows} of {len(rows)}. The attached CSV has the full list.</p>'
    details = (
        '<table width="100%" cellspacing="0" cellpadding="0" style="font-size:12px;border-collapse:collapse;">'
        '<tr style="background:#f8fafc;text-align:left;">'
        '<th style="padding:6px 8px;">Date</th><th style="padding:6px 8px;">Client</th>'
        '<th style="padding:6px 8px;">CVE</th><th style="padding:6px 8px;">Title</th>'
        '<th style="padding:6px 8px;">Severity</th>'
        f'<th style="padding:6px 8px;">{"Advisory" if content == "sent_reports" else "Status"}</th></tr>'
        + "".join(detail_rows) + "</table>" + more
        if rows else f'<p style="color:#6b7280;">No {e(what.lower())} in this period.</p>'
    )
    test_banner = (
        '<div style="background:#fef3c7;color:#92400e;padding:8px 12px;font-size:12px;margin-bottom:12px;">'
        'TEST SEND — triggered manually from the Report Scheduler.</div>' if is_test else ""
    )

    return f"""<!DOCTYPE html><html><body style="margin:0;padding:0;background:#f4f6f8;font-family:Arial,sans-serif;">
<table width="100%" cellspacing="0" cellpadding="0" style="background:#f4f6f8;padding:24px 0;"><tr><td align="center">
<table width="760" cellspacing="0" cellpadding="0" style="background:#fff;border:1px solid #d9dee5;border-top:6px solid #d71920;">
<tr><td style="padding:24px 30px 8px;">
  {test_banner}
  <div style="font-size:11px;color:#6b7280;text-transform:uppercase;letter-spacing:1px;font-weight:bold;">CTI Platform — Scheduled Report</div>
  <h1 style="margin:8px 0 4px;font-size:22px;color:#111827;">{e(schedule_name)}</h1>
  <div style="font-size:13px;color:#374151;">{e(what)} from <b>{e(_fmt_dt(period_start))}</b> to <b>{e(_fmt_dt(period_end))}</b></div>
</td></tr>
<tr><td style="padding:12px 30px;"><table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;"><tr>{kpi_html}</tr></table></td></tr>
<tr><td style="padding:4px 30px;font-size:13px;color:#374151;">
  Alerts raised in this period: <b>{stats.get("raised", 0)}</b>
  (pending {stats.get("pending", 0)}, approved {stats.get("approved", 0)}, rejected {stats.get("rejected", 0)})
</td></tr>
<tr><td style="padding:12px 30px;">
  <h3 style="margin:0 0 6px;font-size:14px;color:#111827;">By client</h3>
  <table cellspacing="0" cellpadding="0" style="font-size:13px;border-collapse:collapse;min-width:300px;">{client_rows}</table>
</td></tr>
<tr><td style="padding:12px 30px 24px;">
  <h3 style="margin:0 0 6px;font-size:14px;color:#111827;">Details</h3>
  {details}
</td></tr>
<tr><td style="padding:14px 30px;background:#111827;color:#e5e7eb;font-size:12px;">
  Automated report from the CTI Automation Platform. The full list is attached as CSV.
</td></tr>
</table></td></tr></table></body></html>"""


# ─── Running a schedule ───────────────────────────────────────────────────────

def period_for(schedule: M.ReportSchedule, end: datetime) -> Tuple[datetime, datetime]:
    return end - timedelta(days=max(1, int(schedule.lookback_days or 7))), end


async def build_report(db: AsyncSession, schedule: M.ReportSchedule, end: datetime, is_test: bool = False):
    start, end = period_for(schedule, end)
    rows = await collect_rows(
        db, content=schedule.content, period_start=start, period_end=end,
        client_ids=schedule.client_ids or None, min_severity=schedule.min_severity,
    )
    stats = await alert_stats(db, start, end, schedule.client_ids or None)
    html = build_html(
        schedule_name=schedule.name, content=schedule.content, period_start=start,
        period_end=end, rows=rows, stats=stats, is_test=is_test,
    )
    return start, end, rows, html, build_csv(rows)


def csv_filename(schedule: M.ReportSchedule, end: datetime) -> str:
    safe = "".join(ch if ch.isalnum() else "_" for ch in schedule.name).strip("_")[:50] or "report"
    return f"{safe}_{end.strftime('%Y-%m-%d')}.csv"


async def run_schedule(
    db: AsyncSession,
    schedule: M.ReportSchedule,
    *,
    now: Optional[datetime] = None,
    is_test: bool = False,
    recipients: Optional[List[str]] = None,
    triggered_by: str = "scheduler",
    sender=None,
) -> M.ReportScheduleRun:
    """Build and email one report. Records a ReportScheduleRun. Never raises on send failure."""
    import asyncio
    from services.email_sender import Attachment, send_email

    sender = sender or send_email
    now = now or datetime.utcnow()
    to = [a for a in (recipients or schedule.recipients or []) if a]
    run = M.ReportScheduleRun(
        schedule_id=schedule.id, started_at=now, is_test=is_test,
        triggered_by=triggered_by, recipients=to, status="running",
    )
    db.add(run)
    await db.flush()

    try:
        start, end, rows, html, csv_bytes = await build_report(db, schedule, now, is_test=is_test)
        run.period_start, run.period_end, run.item_count = start, end, len(rows)

        if not rows and not schedule.send_when_empty and not is_test:
            run.status = "skipped_empty"
        else:
            subject = (
                f"{'[TEST] ' if is_test else ''}[CTI Report] {schedule.name} — "
                f"{start.strftime('%d %b')} to {end.strftime('%d %b %Y')} ({len(rows)})"
            )
            attachment = Attachment(csv_filename(schedule, end), csv_bytes, "text/csv")
            cc = None if is_test else schedule.cc
            await asyncio.get_running_loop().run_in_executor(
                None, lambda: sender(to, subject, html, [attachment], cc)
            )
            run.status = "sent"
    except Exception as e:  # noqa: BLE001 — recorded on the run
        logger.error("[ReportScheduler] %s failed: %s", schedule.name, e, exc_info=True)
        run.status = "failed"
        run.error = str(e)[:2000]

    run.finished_at = datetime.utcnow()
    if not is_test:
        schedule.last_run_at = now
        schedule.last_status = run.status
        schedule.last_error = run.error
    await db.commit()
    logger.info(
        "[ReportScheduler] %s run=%s status=%s items=%d test=%s",
        schedule.name, run.id, run.status, run.item_count or 0, is_test,
    )
    return run


async def dispatch_due(db: AsyncSession, now: Optional[datetime] = None, sender=None) -> int:
    """
    Send every enabled schedule whose next_run_at is due. Safe to run
    concurrently: rows are claimed with FOR UPDATE SKIP LOCKED and their
    next_run_at is advanced and committed before anything is sent.
    """
    now = now or datetime.utcnow()
    claimed = (await db.execute(
        select(M.ReportSchedule)
        .where(
            M.ReportSchedule.enabled.is_(True),
            M.ReportSchedule.next_run_at.isnot(None),
            M.ReportSchedule.next_run_at <= now,
        )
        .with_for_update(skip_locked=True)
    )).scalars().all()

    ids = []
    for s in claimed:
        s.next_run_at = next_run_for(s, now)
        ids.append(s.id)
    await db.commit()

    for sid in ids:
        schedule = await db.get(M.ReportSchedule, sid)
        if schedule:
            await run_schedule(db, schedule, now=now, sender=sender)
    return len(ids)
