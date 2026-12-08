# api/report_schedules.py
"""Custom Report Scheduler API."""
import logging
from datetime import date, datetime
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import require_admin, require_reader
from core.database import get_db
from models import db_models as M
from services.reporting import scheduler as svc

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/report-schedules", tags=["Report Scheduler"])


# ─── Schemas ──────────────────────────────────────────────────────────────────

class ScheduleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    enabled: bool = True
    frequency: Literal["daily", "weekly", "monthly", "dates"] = "weekly"
    days_of_week: Optional[List[int]] = None
    day_of_month: Optional[int] = Field(None, ge=1, le=31)
    run_dates: Optional[List[date]] = None
    time_of_day: str = Field("08:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    timezone: str = "UTC"
    lookback_days: int = Field(7, ge=1, le=366)
    content: Literal["sent_reports", "alerts"] = "sent_reports"
    client_ids: Optional[List[str]] = None
    min_severity: Optional[Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]] = None
    send_when_empty: bool = True
    recipients: List[EmailStr] = Field(..., min_length=1, max_length=50)
    cc: Optional[List[EmailStr]] = Field(None, max_length=50)

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v):
        if not svc.is_valid_tz(v):
            raise ValueError(f"Unknown time zone: {v}")
        return v

    @field_validator("days_of_week")
    @classmethod
    def _dow(cls, v):
        if v is None:
            return v
        if any(d < 0 or d > 6 for d in v):
            raise ValueError("days_of_week values must be 0 (Monday) to 6 (Sunday)")
        return sorted(set(v))

    @field_validator("min_severity", mode="before")
    @classmethod
    def _sev(cls, v):
        return v.upper() if isinstance(v, str) and v else None

    @model_validator(mode="after")
    def _frequency_fields(self):
        if self.frequency == "weekly" and not self.days_of_week:
            raise ValueError("Pick at least one day of the week")
        if self.frequency == "monthly" and not self.day_of_month:
            raise ValueError("Pick a day of the month")
        if self.frequency == "dates" and not self.run_dates:
            raise ValueError("Pick at least one date")
        return self


class TestSendIn(BaseModel):
    recipients: Optional[List[EmailStr]] = Field(None, max_length=50)


def _iso(d: Optional[datetime]) -> Optional[str]:
    # Stored values are naive UTC; mark them so browsers convert correctly.
    return d.isoformat() + "Z" if d else None


def _run_out(r: M.ReportScheduleRun) -> dict:
    return {
        "id": r.id, "status": r.status, "is_test": r.is_test, "triggered_by": r.triggered_by,
        "recipients": r.recipients or [], "item_count": r.item_count or 0, "error": r.error,
        "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at),
        "period_start": _iso(r.period_start), "period_end": _iso(r.period_end),
    }


def _out(s: M.ReportSchedule) -> dict:
    return {
        "id": s.id, "name": s.name, "description": s.description, "enabled": s.enabled,
        "frequency": s.frequency, "days_of_week": s.days_of_week or [],
        "day_of_month": s.day_of_month, "run_dates": s.run_dates or [],
        "time_of_day": s.time_of_day, "timezone": s.timezone,
        "lookback_days": s.lookback_days, "content": s.content,
        "client_ids": s.client_ids or [], "min_severity": s.min_severity,
        "send_when_empty": s.send_when_empty,
        "recipients": s.recipients or [], "cc": s.cc or [],
        "created_by": s.created_by, "created_at": _iso(s.created_at), "updated_at": _iso(s.updated_at),
        "next_run_at": _iso(s.next_run_at), "last_run_at": _iso(s.last_run_at),
        "last_status": s.last_status, "last_error": s.last_error,
        "summary": svc.describe_schedule(s),
    }


def _apply(s: M.ReportSchedule, body: ScheduleIn) -> None:
    data = body.model_dump()
    data["run_dates"] = sorted({d.isoformat() for d in (body.run_dates or [])}) or None
    data["recipients"] = [str(a).lower() for a in body.recipients]
    data["cc"] = [str(a).lower() for a in (body.cc or [])] or None
    data["client_ids"] = body.client_ids or None
    for k, v in data.items():
        setattr(s, k, v)
    s.next_run_at = svc.next_run_for(s, datetime.utcnow()) if s.enabled else None


async def _get(db: AsyncSession, schedule_id: str) -> M.ReportSchedule:
    s = await db.get(M.ReportSchedule, schedule_id)
    if not s:
        raise HTTPException(404, "Schedule not found")
    return s


# ─── Routes ───────────────────────────────────────────────────────────────────

@router.get("")
async def list_schedules(_: M.User = Depends(require_reader), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(M.ReportSchedule).order_by(M.ReportSchedule.name))).scalars().all()
    return [_out(s) for s in rows]


@router.post("", status_code=201)
async def create_schedule(body: ScheduleIn, user: M.User = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    if body.client_ids:
        await _check_clients(db, body.client_ids)
    s = M.ReportSchedule(created_by=user.username)
    _apply(s, body)
    db.add(s)
    await db.commit()
    await db.refresh(s)
    logger.info("[ReportScheduler] Created '%s' by %s (next %s)", s.name, user.username, s.next_run_at)
    return _out(s)


@router.get("/{schedule_id}")
async def get_schedule(schedule_id: str, _: M.User = Depends(require_reader), db: AsyncSession = Depends(get_db)):
    return _out(await _get(db, schedule_id))


@router.put("/{schedule_id}")
async def update_schedule(schedule_id: str, body: ScheduleIn, _: M.User = Depends(require_admin),
                          db: AsyncSession = Depends(get_db)):
    s = await _get(db, schedule_id)
    if body.client_ids:
        await _check_clients(db, body.client_ids)
    _apply(s, body)
    await db.commit()
    await db.refresh(s)
    return _out(s)


@router.delete("/{schedule_id}", status_code=204)
async def delete_schedule(schedule_id: str, _: M.User = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    s = await _get(db, schedule_id)
    await db.delete(s)
    await db.commit()


@router.post("/{schedule_id}/test")
async def send_test(schedule_id: str, body: Optional[TestSendIn] = None,
                    user: M.User = Depends(require_admin), db: AsyncSession = Depends(get_db)):
    """Send the report now (marked TEST), to the given recipients or the schedule's own."""
    from services.email_sender import email_configured

    s = await _get(db, schedule_id)
    if not email_configured():
        raise HTTPException(400, "Email is not configured on the server (Graph API or SMTP settings).")
    recipients = [str(a).lower() for a in (body.recipients if body and body.recipients else s.recipients or [])]
    run = await svc.run_schedule(db, s, is_test=True, recipients=recipients, triggered_by=user.username)
    if run.status == "failed":
        raise HTTPException(502, f"Send failed: {run.error}")
    return _run_out(run)


@router.get("/{schedule_id}/preview")
async def preview(schedule_id: str, format: Literal["html", "csv"] = Query("html"),
                  _: M.User = Depends(require_reader), db: AsyncSession = Depends(get_db)):
    """What the report would contain if it ran now. Sends nothing."""
    s = await _get(db, schedule_id)
    now = datetime.utcnow()
    _, end, _, html, csv_bytes = await svc.build_report(db, s, now)
    if format == "csv":
        return Response(
            content=csv_bytes, media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{svc.csv_filename(s, end)}"'},
        )
    # Sandbox the preview: it is rendered in an iframe by the UI.
    return HTMLResponse(html, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:"})


@router.get("/{schedule_id}/runs")
async def list_runs(schedule_id: str, limit: int = Query(20, ge=1, le=200),
                    _: M.User = Depends(require_reader), db: AsyncSession = Depends(get_db)):
    await _get(db, schedule_id)
    rows = (await db.execute(
        select(M.ReportScheduleRun)
        .where(M.ReportScheduleRun.schedule_id == schedule_id)
        .order_by(desc(M.ReportScheduleRun.started_at))
        .limit(limit)
    )).scalars().all()
    return [_run_out(r) for r in rows]


async def _check_clients(db: AsyncSession, client_ids: List[str]) -> None:
    found = set((await db.execute(select(M.Client.id).where(M.Client.id.in_(client_ids)))).scalars())
    missing = [c for c in client_ids if c not in found]
    if missing:
        raise HTTPException(400, f"Unknown client id(s): {', '.join(missing)}")
