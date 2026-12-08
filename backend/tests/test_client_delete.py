import os

from sqlalchemy import func, select

from models import db_models as M
from tests.factories import make_alert, make_client, make_cve, make_report


async def _count(db, model):
    return await db.scalar(select(func.count()).select_from(model))


async def test_delete_client_removes_assets_alerts_reports(admin_client, db, tmp_path, monkeypatch):
    from core.config import settings
    monkeypatch.setattr(settings, "REPORT_OUTPUT_DIR", str(tmp_path))

    client = await make_client(db, assets=("FortiOS", "Exchange"))
    other = await make_client(db, name="Other", email="o@o.test")
    cve = await make_cve(db)
    alert = await make_alert(db, cve, client)
    other_alert = await make_alert(db, cve, other)
    f = tmp_path / "ADV_advisory.docx"
    f.write_bytes(b"docx")
    await make_report(db, alert, pdf_path=str(f))
    await make_report(db, other_alert)

    r = await admin_client.delete(f"/api/clients/{client.id}")
    assert r.status_code == 204, r.text

    db.expunge_all()
    assert await db.get(M.Client, client.id) is None
    assert await db.scalar(select(func.count()).select_from(M.ClientAsset).where(M.ClientAsset.client_id == client.id)) == 0
    assert await db.scalar(select(func.count()).select_from(M.Alert).where(M.Alert.client_id == client.id)) == 0
    assert await db.scalar(select(func.count()).select_from(M.Report).where(M.Report.client_id == client.id)) == 0
    assert not f.exists()

    # Unrelated data survives, and the CVE itself is kept.
    assert await db.get(M.Client, other.id) is not None
    assert await _count(db, M.Alert) == 1
    assert await _count(db, M.Report) == 1
    assert await db.get(M.CVE, cve.id) is not None

    r = await admin_client.get("/api/clients")
    assert [c["id"] for c in r.json()] == [other.id]


async def test_delete_client_404(admin_client):
    r = await admin_client.delete("/api/clients/does-not-exist")
    assert r.status_code == 404


async def test_delete_client_requires_admin(reader_client, db):
    client = await make_client(db)
    r = await reader_client.delete(f"/api/clients/{client.id}")
    assert r.status_code == 403
    assert await db.get(M.Client, client.id) is not None


async def test_delete_cve_cascades_alerts(admin_client, db):
    client = await make_client(db)
    cve = await make_cve(db)
    alert = await make_alert(db, cve, client)
    await make_report(db, alert)

    r = await admin_client.delete(f"/api/cves/{cve.id}")
    assert r.status_code == 204, r.text
    db.expunge_all()
    assert await _count(db, M.Alert) == 0
    assert await _count(db, M.Report) == 0
    assert await db.get(M.Client, client.id) is not None


async def test_report_file_cleanup_stays_inside_output_dir(tmp_path, monkeypatch):
    from api.routes import _remove_report_files
    from core.config import settings

    monkeypatch.setattr(settings, "REPORT_OUTPUT_DIR", str(tmp_path / "out"))
    os.makedirs(tmp_path / "out")
    outside = tmp_path / "keep.txt"
    outside.write_text("x")
    assert _remove_report_files([str(outside), None, str(tmp_path / "out" / "missing.docx")]) == 0
    assert outside.exists()


async def test_delete_client_keeps_audit_logs(admin_client, db):
    client = await make_client(db)
    cve = await make_cve(db)
    db.add(M.PatchTuesdaySend(subject="PT", client_id=client.id, client_name=client.name,
                              recipient_email="x@y.test", triggered_by="admin"))
    db.add(M.CVERematchLog(cve_id=cve.id, triggered_by="admin", client_id=client.id, client_name=client.name))
    await db.commit()
    r = await admin_client.delete(f"/api/clients/{client.id}")
    assert r.status_code == 204, r.text
    db.expunge_all()
    pt = (await db.execute(select(M.PatchTuesdaySend))).scalar_one()
    log = (await db.execute(select(M.CVERematchLog))).scalar_one()
    assert pt.client_id is None and pt.client_name == "Acme"
    assert log.client_id is None
