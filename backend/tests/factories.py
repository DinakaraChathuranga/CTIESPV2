from datetime import datetime
import uuid

from models import db_models as M


async def make_client(db, name="Acme", email="soc@acme.test", assets=("FortiOS",)):
    c = M.Client(name=name, email=email, company=name)
    db.add(c)
    await db.flush()
    for a in assets:
        db.add(M.ClientAsset(client_id=c.id, asset_name=a))
    await db.commit()
    return c


async def make_cve(db, cve_ids=None, severity="CRITICAL", title="Test vuln", **kw):
    cve = M.CVE(
        cve_ids=cve_ids or f"CVE-2026-{uuid.uuid4().int % 100000:05d}",
        title=title, severity=severity, cvss_score=kw.pop("cvss_score", 9.8),
        description=kw.pop("description", "A test vulnerability."),
        affected_products=kw.pop("affected_products", ["Fortinet FortiOS"]),
        source=kw.pop("source", "nvd"), **kw,
    )
    db.add(cve)
    await db.commit()
    return cve


async def make_alert(db, cve, client, **kw):
    a = M.Alert(
        cve_id=cve.id, client_id=client.id,
        status=kw.pop("status", "pending"),
        match_score=kw.pop("match_score", 0.97),
        matched_assets=kw.pop("matched_assets", ["FortiOS"]),
        **kw,
    )
    db.add(a)
    await db.commit()
    return a


async def make_report(db, alert, status="sent", sent_at=None, pdf_path=None, **kw):
    r = M.Report(
        alert_id=alert.id, cve_id=alert.cve_id, client_id=alert.client_id,
        alert_number=kw.pop("alert_number", f"MITESP-{uuid.uuid4().hex[:6].upper()}"),
        report_data=kw.pop("report_data", {"title": "Advisory"}),
        status=status, sent_at=sent_at, pdf_path=pdf_path,
        generated_at=kw.pop("generated_at", datetime.utcnow()), **kw,
    )
    db.add(r)
    await db.commit()
    return r
