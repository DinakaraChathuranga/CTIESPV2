from models import db_models as M
from tests.factories import make_alert, make_client, make_cve


async def test_not_matched_verdict_cannot_be_approved(reader_client, db, _no_celery):
    client = await make_client(db)
    cve = await make_cve(db)
    alert = await make_alert(db, cve, client, match_score=0.99, ai_verdict="NOT_MATCHED")

    r = await reader_client.patch(f"/api/alerts/{alert.id}", json={"status": "approved"})
    assert r.status_code == 400
    db.expunge_all()
    assert (await db.get(M.Alert, alert.id)).status == "pending"  # not left half-approved
    assert not _no_celery


async def test_low_score_refused_without_status_change(reader_client, db):
    client = await make_client(db)
    cve = await make_cve(db)
    alert = await make_alert(db, cve, client, match_score=0.5, ai_verdict="MATCHED")
    r = await reader_client.patch(f"/api/alerts/{alert.id}", json={"status": "approved"})
    assert r.status_code == 400
    db.expunge_all()
    assert (await db.get(M.Alert, alert.id)).status == "pending"


async def test_matched_verdict_approves_and_queues_report(reader_client, db, _no_celery):
    client = await make_client(db)
    cve = await make_cve(db)
    alert = await make_alert(db, cve, client, match_score=0.99, ai_verdict="MATCHED")
    r = await reader_client.patch(f"/api/alerts/{alert.id}", json={"status": "approved"})
    assert r.status_code == 200, r.text
    assert [c[0] for c in _no_celery] == ["generate_report_task"]


async def test_bulk_approve_skips_not_matched(reader_client, db, _no_celery):
    client = await make_client(db)
    cve1, cve2 = await make_cve(db), await make_cve(db)
    good = await make_alert(db, cve1, client, match_score=0.99, ai_verdict="MATCHED")
    bad = await make_alert(db, cve2, client, match_score=0.99, ai_verdict="NOT_MATCHED")
    r = await reader_client.post("/api/alerts/bulk-approve", json={"alert_ids": [good.id, bad.id]})
    body = r.json()
    assert body["approved"] == 1 and body["skipped"] == 1


async def test_bulk_verify_stores_successful_verdicts(reader_client, db, monkeypatch):
    import services.matching.verifier as verifier

    async def fake_verify(**kw):
        return {"verdict": "MATCHED", "confidence": 0.9, "reason": "r", "recommended_action": "a", "error": None}

    monkeypatch.setattr(verifier, "verify_cve_asset_match", fake_verify)
    client = await make_client(db)
    cve = await make_cve(db)
    alert = await make_alert(db, cve, client, match_score=0.9)
    r = await reader_client.post("/api/alerts/bulk-verify", json={"alert_ids": [alert.id]})
    assert r.json()["verified"] == 1, r.text
    db.expunge_all()
    assert (await db.get(M.Alert, alert.id)).ai_verdict == "MATCHED"


async def test_sample_reports_list_route_exists(reader_client):
    r = await reader_client.get("/api/sample-reports")
    assert r.status_code == 200
    assert r.json() == []


async def test_report_files_not_publicly_served(reader_client):
    r = await reader_client.get("/files/reports/anything.docx")
    assert r.status_code == 404


def test_email_html_escapes_feed_content():
    from api.routes import _build_email_html

    html = _build_email_html(
        {"title": "<script>alert(1)</script>", "impact": ["<img src=x onerror=1>"]},
        "ADV-1", "Client <b>",
    )
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x" not in html
    assert "Client &lt;b&gt;" in html


def test_default_jwt_secret_is_replaced():
    from core.config import Settings

    s = Settings(JWT_SECRET="change-this-to-a-random-secret-in-production")
    assert s.JWT_SECRET != "change-this-to-a-random-secret-in-production"
    assert len(s.JWT_SECRET) == 64


def test_all_tasks_land_on_a_consumed_queue():
    from workers.celery_app import app
    import workers.tasks  # noqa: F401  (register tasks)

    consumed = {"cti_feeds", "reports", "default"}
    routes = app.conf.task_routes
    assert app.conf.task_default_queue in consumed
    for name in app.tasks:
        if name.startswith("workers.tasks."):
            q = routes.get(name, {}).get("queue", app.conf.task_default_queue)
            assert q in consumed, name


def test_email_redirect_switch_rewrites_every_graph_send(monkeypatch):
    import json
    import urllib.request
    from core.config import settings
    from api.routes import _graph_send_mail

    sent = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: sent.append(json.loads(req.data)))
    monkeypatch.setattr(settings, "EMAIL_REDIRECT_TO", "tester@example.com")
    _graph_send_mail("tok", [{"emailAddress": {"address": "client@real.test"}}],
                     [{"emailAddress": {"address": "cc@real.test"}}], "Advisory", "<p>x</p>")
    msg = sent[0]["message"]
    assert [r["emailAddress"]["address"] for r in msg["toRecipients"]] == ["tester@example.com"]
    assert msg["ccRecipients"] == []
    assert "client@real.test" in msg["subject"]

    monkeypatch.setattr(settings, "EMAIL_REDIRECT_TO", "")
    _graph_send_mail("tok", [{"emailAddress": {"address": "client@real.test"}}], [], "Advisory", "<p>x</p>")
    assert sent[1]["message"]["toRecipients"][0]["emailAddress"]["address"] == "client@real.test"


async def test_override_available_for_any_pending_alert(admin_client, db):
    from tests.factories import make_alert, make_client, make_cve
    from models import db_models as M

    client = await make_client(db)
    cve = await make_cve(db)
    cases = [
        dict(ai_verdict="NOT_MATCHED", match_score=0.97),
        dict(ai_verdict="MATCHED", match_score=0.74, match_method="ai_screen"),
        dict(ai_verdict="MATCHED", match_score=0.60, match_method="semantic"),
        dict(ai_verdict=None, match_score=0.5),
    ]
    ids = []
    for i, kw in enumerate(cases):
        other = await make_client(db, name=f"C{i}", email=f"c{i}@x.test")
        ids.append((await make_alert(db, cve, other, **kw)).id)
    for alert_id in ids:
        r = await admin_client.post(f"/api/alerts/{alert_id}/override-approve",
                                    json={"override_reason": "Analyst confirmed asset in scope"})
        assert r.status_code == 200, r.text
    db.expunge_all()
    for alert_id in ids:
        a = await db.get(M.Alert, alert_id)
        assert a.status == "approved" and a.overridden_by == "admin" and "[OVERRIDE]" in a.notes


async def test_ai_screen_alert_can_be_approved_normally(admin_client, db):
    from tests.factories import make_alert, make_client, make_cve

    client = await make_client(db)
    cve = await make_cve(db)
    a = await make_alert(db, cve, client, ai_verdict="MATCHED", match_score=0.82, match_method="ai_screen")
    r = await admin_client.patch(f"/api/alerts/{a.id}", json={"status": "approved"})
    assert r.status_code == 200, r.text
