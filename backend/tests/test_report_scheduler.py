import csv
import io
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from models import db_models as M
from services.reporting import scheduler as svc
from tests.factories import make_alert, make_client, make_cve, make_report


# ─── next-run computation ─────────────────────────────────────────────────────

def test_weekly_monday_in_colombo():
    # Fri 2026-12-04 10:00 UTC -> next Monday 08:00 Asia/Colombo (UTC+5:30) = 02:30 UTC
    nxt = svc.compute_next_run(frequency="weekly", time_of_day="08:00", tz_name="Asia/Colombo",
                               after=datetime(2026, 12, 4, 10, 0), days_of_week=[0])
    assert nxt == datetime(2026, 12, 7, 2, 30)


def test_weekly_same_day_later_and_strictly_after():
    monday_0230 = datetime(2026, 12, 7, 2, 30)
    nxt = svc.compute_next_run(frequency="weekly", time_of_day="08:00", tz_name="Asia/Colombo",
                               after=monday_0230 - timedelta(minutes=1), days_of_week=[0])
    assert nxt == monday_0230
    nxt = svc.compute_next_run(frequency="weekly", time_of_day="08:00", tz_name="Asia/Colombo",
                               after=monday_0230, days_of_week=[0])
    assert nxt == monday_0230 + timedelta(days=7)


def test_weekly_multiple_days():
    nxt = svc.compute_next_run(frequency="weekly", time_of_day="09:00", tz_name="UTC",
                               after=datetime(2026, 12, 7, 10, 0), days_of_week=[0, 3])  # Mon, Thu
    assert nxt == datetime(2026, 12, 10, 9, 0)


def test_daily():
    nxt = svc.compute_next_run(frequency="daily", time_of_day="06:15", tz_name="UTC",
                               after=datetime(2026, 12, 8, 7, 0))
    assert nxt == datetime(2026, 12, 9, 6, 15)


def test_monthly_clamps_to_month_end():
    nxt = svc.compute_next_run(frequency="monthly", time_of_day="08:00", tz_name="UTC",
                               after=datetime(2027, 2, 1), day_of_month=31)
    assert nxt == datetime(2027, 2, 28, 8, 0)


def test_selected_dates_and_exhaustion():
    dates = ["2026-12-15", "2026-12-01", "2027-01-05"]
    nxt = svc.compute_next_run(frequency="dates", time_of_day="10:00", tz_name="UTC",
                               after=datetime(2026, 12, 8), run_dates=dates)
    assert nxt == datetime(2026, 12, 15, 10, 0)
    assert svc.compute_next_run(frequency="dates", time_of_day="10:00", tz_name="UTC",
                                after=datetime(2027, 2, 1), run_dates=dates) is None


def test_dst_zone():
    # London is UTC+1 in July
    nxt = svc.compute_next_run(frequency="daily", time_of_day="08:00", tz_name="Europe/London",
                               after=datetime(2027, 7, 1, 0, 0))
    assert nxt == datetime(2027, 7, 1, 7, 0)


# ─── rendering ────────────────────────────────────────────────────────────────

def test_csv_neutralises_formulas_and_has_header():
    rows = [{k: "" for k, _ in svc.CSV_COLUMNS} | {"title": "=HYPERLINK(\"x\")", "kev": True, "date": datetime(2026, 1, 1)}]
    data = svc.build_csv(rows).decode("utf-8-sig")
    parsed = list(csv.reader(io.StringIO(data)))
    assert parsed[0][0] == "Date (UTC)"
    assert parsed[1][5].startswith("'=")
    assert "Yes" in parsed[1]


def test_html_escapes():
    html = svc.build_html(schedule_name="<b>x</b>", content="sent_reports",
                          period_start=datetime(2026, 1, 1), period_end=datetime(2026, 1, 8),
                          rows=[], stats={})
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html


# ─── data collection + sending ────────────────────────────────────────────────

async def _seed(db):
    now = datetime.utcnow()
    acme = await make_client(db, name="Acme")
    beta = await make_client(db, name="Beta", email="b@b.test")
    c1 = await make_cve(db, cve_ids="CVE-2026-0001", severity="CRITICAL", title="Crit bug")
    c2 = await make_cve(db, cve_ids="CVE-2026-0002", severity="MEDIUM", title="Med bug")
    c3 = await make_cve(db, cve_ids="CVE-2026-0003", severity="HIGH", title="Old bug")
    a1 = await make_alert(db, c1, acme, status="approved")
    a2 = await make_alert(db, c2, beta, status="approved")
    a3 = await make_alert(db, c3, acme, status="approved")
    a4 = await make_alert(db, c2, acme, status="pending")
    await make_report(db, a1, status="sent", sent_at=now - timedelta(days=1), alert_number="ADV-1")
    # legacy auto-send: status sent but no sent_at -> uses generated_at
    await make_report(db, a2, status="sent", sent_at=None, generated_at=now - timedelta(days=2), alert_number="ADV-2")
    await make_report(db, a3, status="sent", sent_at=now - timedelta(days=30), alert_number="ADV-OLD")
    await make_report(db, a4, status="draft", alert_number="ADV-DRAFT")
    return acme, beta


async def test_collect_sent_reports_window_and_filters(db):
    acme, _ = await _seed(db)
    now = datetime.utcnow()
    rows = await svc.collect_rows(db, content="sent_reports", period_start=now - timedelta(days=7), period_end=now)
    assert sorted(r["advisory_number"] for r in rows) == ["ADV-1", "ADV-2"]

    rows = await svc.collect_rows(db, content="sent_reports", period_start=now - timedelta(days=7),
                                  period_end=now, client_ids=[acme.id])
    assert [r["advisory_number"] for r in rows] == ["ADV-1"]

    rows = await svc.collect_rows(db, content="sent_reports", period_start=now - timedelta(days=7),
                                  period_end=now, min_severity="HIGH")
    assert [r["cve_ids"] for r in rows] == ["CVE-2026-0001"]


async def test_collect_alerts_mode(db):
    await _seed(db)
    now = datetime.utcnow()
    rows = await svc.collect_rows(db, content="alerts", period_start=now - timedelta(days=7), period_end=now + timedelta(seconds=5))
    assert len(rows) == 4
    assert {r["alert_status"] for r in rows} == {"approved", "pending"}


SCHEDULE = {
    "name": "Weekly CTI alert summary",
    "frequency": "weekly",
    "days_of_week": [0],
    "time_of_day": "08:00",
    "timezone": "Asia/Colombo",
    "lookback_days": 7,
    "recipients": ["soc-lead@example.com"],
}


async def test_crud_and_next_run(admin_client):
    r = await admin_client.post("/api/report-schedules", json=SCHEDULE)
    assert r.status_code == 201, r.text
    s = r.json()
    nxt = datetime.fromisoformat(s["next_run_at"].rstrip("Z"))
    assert nxt > datetime.utcnow()
    assert nxt.weekday() == 0 and (nxt.hour, nxt.minute) == (2, 30)  # Monday 08:00 Colombo
    assert s["summary"] == "Every Monday at 08:00 (Asia/Colombo)"

    r = await admin_client.put(f"/api/report-schedules/{s['id']}", json=SCHEDULE | {"enabled": False})
    assert r.json()["next_run_at"] is None

    r = await admin_client.get("/api/report-schedules")
    assert len(r.json()) == 1

    r = await admin_client.delete(f"/api/report-schedules/{s['id']}")
    assert r.status_code == 204
    assert (await admin_client.get("/api/report-schedules")).json() == []


@pytest.mark.parametrize("bad", [
    {"frequency": "weekly", "days_of_week": []},
    {"frequency": "monthly", "day_of_month": None},
    {"frequency": "dates", "run_dates": []},
    {"time_of_day": "25:00"},
    {"timezone": "Mars/Base"},
    {"recipients": []},
    {"recipients": ["not-an-email"]},
])
async def test_validation(admin_client, bad):
    r = await admin_client.post("/api/report-schedules", json=SCHEDULE | bad)
    assert r.status_code == 422, r.text


async def test_reader_can_view_but_not_edit(reader_client):
    assert (await reader_client.get("/api/report-schedules")).status_code == 200
    assert (await reader_client.post("/api/report-schedules", json=SCHEDULE)).status_code == 403


async def test_preview_html_and_csv(admin_client, db):
    await _seed(db)
    s = (await admin_client.post("/api/report-schedules", json=SCHEDULE)).json()
    r = await admin_client.get(f"/api/report-schedules/{s['id']}/preview")
    assert r.status_code == 200 and "ADV-1" in r.text and "ADV-OLD" not in r.text
    r = await admin_client.get(f"/api/report-schedules/{s['id']}/preview?format=csv")
    assert r.headers["content-type"].startswith("text/csv")
    assert "Weekly_CTI_alert_summary_" in r.headers["content-disposition"]
    assert len(list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))) == 3  # header + 2


async def test_send_test_now(admin_client, db, monkeypatch):
    import services.email_sender as es

    sent = []
    monkeypatch.setattr(es, "email_configured", lambda: True)
    monkeypatch.setattr(es, "send_email", lambda to, subject, html, attachments=None, cc=None: sent.append((to, subject, attachments, cc)) or "graph")
    await _seed(db)
    s = (await admin_client.post("/api/report-schedules", json=SCHEDULE | {"cc": ["boss@example.com"]})).json()

    r = await admin_client.post(f"/api/report-schedules/{s['id']}/test", json={"recipients": ["me@example.com"]})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "sent" and r.json()["item_count"] == 2
    to, subject, attachments, cc = sent[0]
    assert to == ["me@example.com"] and subject.startswith("[TEST]") and cc is None
    assert attachments[0].filename.endswith(".csv") and b"ADV-1" in attachments[0].content

    runs = (await admin_client.get(f"/api/report-schedules/{s['id']}/runs")).json()
    assert len(runs) == 1 and runs[0]["is_test"]
    # A test send must not move the real schedule
    again = (await admin_client.get(f"/api/report-schedules/{s['id']}")).json()
    assert again["next_run_at"] == s["next_run_at"] and again["last_run_at"] is None


async def test_send_test_reports_failure(admin_client, monkeypatch):
    import services.email_sender as es

    def boom(*a, **k):
        raise RuntimeError("Graph API error 403")

    monkeypatch.setattr(es, "email_configured", lambda: True)
    monkeypatch.setattr(es, "send_email", boom)
    s = (await admin_client.post("/api/report-schedules", json=SCHEDULE)).json()
    r = await admin_client.post(f"/api/report-schedules/{s['id']}/test")
    assert r.status_code == 502 and "403" in r.json()["detail"]


async def test_send_test_requires_email_config(admin_client, monkeypatch):
    import services.email_sender as es
    monkeypatch.setattr(es, "email_configured", lambda: False)
    s = (await admin_client.post("/api/report-schedules", json=SCHEDULE)).json()
    r = await admin_client.post(f"/api/report-schedules/{s['id']}/test")
    assert r.status_code == 400


async def test_dispatch_due_sends_once_and_advances(db):
    await _seed(db)
    s = M.ReportSchedule(name="Weekly", frequency="weekly", days_of_week=[0], time_of_day="08:00",
                         timezone="UTC", recipients=["a@example.com"], lookback_days=7)
    db.add(s)
    await db.commit()
    s.next_run_at = datetime.utcnow() - timedelta(minutes=1)
    await db.commit()

    sent = []
    sender = lambda to, subject, html, attachments=None, cc=None: sent.append(subject)  # noqa: E731
    assert await svc.dispatch_due(db, sender=sender) == 1
    assert await svc.dispatch_due(db, sender=sender) == 0  # already advanced -> no double send
    assert len(sent) == 1

    db.expunge_all()
    fresh = await db.get(M.ReportSchedule, s.id)
    assert fresh.last_status == "sent"
    assert fresh.next_run_at > datetime.utcnow() and fresh.next_run_at.weekday() == 0


async def test_dispatch_skips_disabled_and_empty(db):
    s1 = M.ReportSchedule(name="Off", enabled=False, frequency="daily", time_of_day="08:00", timezone="UTC",
                          recipients=["a@example.com"], next_run_at=datetime.utcnow() - timedelta(hours=1))
    s2 = M.ReportSchedule(name="Quiet", frequency="daily", time_of_day="08:00", timezone="UTC",
                          recipients=["a@example.com"], send_when_empty=False,
                          next_run_at=datetime.utcnow() - timedelta(hours=1))
    db.add_all([s1, s2])
    await db.commit()
    sent = []
    assert await svc.dispatch_due(db, sender=lambda *a, **k: sent.append(a)) == 1
    assert sent == []
    run = (await db.execute(select(M.ReportScheduleRun))).scalar_one()
    assert run.status == "skipped_empty"


async def test_dispatch_records_failure(db):
    s = M.ReportSchedule(name="Fails", frequency="daily", time_of_day="08:00", timezone="UTC",
                         recipients=["a@example.com"], next_run_at=datetime.utcnow() - timedelta(hours=1))
    db.add(s)
    await db.commit()

    def boom(*a, **k):
        raise RuntimeError("smtp down")

    await svc.dispatch_due(db, sender=boom)
    db.expunge_all()
    fresh = await db.get(M.ReportSchedule, s.id)
    assert fresh.last_status == "failed" and "smtp down" in fresh.last_error
    assert fresh.next_run_at > datetime.utcnow()  # still scheduled for next time


async def test_deleting_client_keeps_schedule_working(admin_client, db, monkeypatch):
    acme, beta = await _seed(db)
    s = (await admin_client.post("/api/report-schedules", json=SCHEDULE | {"client_ids": [acme.id]})).json()
    assert (await admin_client.delete(f"/api/clients/{acme.id}")).status_code == 204
    r = await admin_client.get(f"/api/report-schedules/{s['id']}/preview")
    assert r.status_code == 200


async def test_patch_tuesday_bulletins_are_included(db):
    acme, _ = await _seed(db)
    now = datetime.utcnow()
    db.add(M.PatchTuesdaySend(subject="December Patch Tuesday", client_id=acme.id, client_name="Acme",
                              recipient_email="soc@acme.test", triggered_by="admin", success=True,
                              sent_at=now - timedelta(hours=3)))
    db.add(M.PatchTuesdaySend(subject="test", client_id=acme.id, client_name="Acme",
                              recipient_email="me@x.test", triggered_by="admin", success=True, is_test=True,
                              sent_at=now - timedelta(hours=3)))
    await db.commit()
    rows = await svc.collect_rows(db, content="sent_reports", period_start=now - timedelta(days=7), period_end=now)
    assert [r["title"] for r in rows if r["advisory_number"] == "Patch Tuesday bulletin"] == ["December Patch Tuesday"]
    assert len(rows) == 3


def test_email_sender_honours_redirect(monkeypatch):
    import services.email_sender as es
    from core.config import settings

    captured = []
    monkeypatch.setattr(settings, "EMAIL_REDIRECT_TO", "tester@example.com")
    monkeypatch.setattr(es, "graph_configured", lambda: True)
    monkeypatch.setattr(es, "_send_graph", lambda to, cc, subject, html, att: captured.append((to, cc, subject)))
    es.send_email(["client@real.test"], "Weekly", "<p/>", cc=["boss@real.test"])
    to, cc, subject = captured[0]
    assert to == ["tester@example.com"] and cc == [] and "client@real.test" in subject
