from sqlalchemy import select

from models import db_models as M
from services.matching.exclusions import ExclusionSet, invalidate_cache
from tests.factories import make_alert, make_client, make_cve


def test_keyword_matching_rules():
    ex = ExclusionSet(["Microsoft", "ms office", "windows"])
    assert ex.asset_hit("Microsoft Exchange Server") == "microsoft"
    assert ex.asset_hit("MS-Office 2019") == "ms office"
    assert ex.asset_hit("microsoftly") is None
    assert ex.asset_hit("FortiOS") is None
    cve = M.CVE(cve_ids="C", title="x", affected_products=[],
                cpe_strings=["cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*"])
    assert ex.cve_hit(cve) == "microsoft"
    assert ExclusionSet(["windows"]).cve_hit(cve) == "windows"
    assert ex.cve_hit(M.CVE(cve_ids="D", title="Zoom bug", affected_products=["Zoom"], cpe_strings=[])) is None
    assert not ExclusionSet([])


async def test_local_matching_skips_excluded_cves_and_assets(db):
    from services.matching.engine import match_cve_to_clients

    await make_client(db, assets=("FortiOS",))
    forti = await make_cve(db, affected_products=[], cpe_strings=["cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*"])
    before = await match_cve_to_clients(forti, db)
    assert before and before[0].matched_assets == ["FortiOS"]

    db.add(M.MatchExclusion(keyword="fortinet"))
    await db.commit()
    invalidate_cache()
    assert await match_cve_to_clients(forti, db) == []


async def test_auto_pipeline_holds_excluded_alert(db, monkeypatch):
    import workers.tasks as tasks

    db.add(M.MatchExclusion(keyword="acmeware"))
    await db.commit()
    client = await make_client(db, assets=("AcmeWare Suite",))
    client.auto_send = True
    await db.commit()
    cve = await make_cve(db, affected_products=["AcmeWare Suite"])
    alert = await make_alert(db, cve, client, matched_assets=["AcmeWare Suite"])

    called = []

    async def boom(**kw):
        called.append(kw)
        raise AssertionError("AI must not be called for excluded CVEs")

    monkeypatch.setattr("services.matching.verifier.verify_cve_asset_match", boom)
    captured = []
    monkeypatch.setattr(tasks, "_run", lambda coro: captured.append(coro))
    tasks.auto_process_alert_task.run(alert.id)
    await captured[0]
    db.expunge_all()
    fresh = await db.get(M.Alert, alert.id)
    assert fresh.status == "pending" and "Excluded keyword 'acmeware'" in (fresh.notes or "")
    assert called == []


async def test_api_crud_and_preview(admin_client, reader_client, db):
    await make_client(db, assets=("Microsoft Exchange Server", "Microsoft 365", "FortiOS"))
    await make_cve(db, cve_ids="CVE-2026-1", affected_products=["Microsoft Exchange Server"])

    r = await admin_client.get("/api/match-exclusions/preview", params={"keyword": "Microsoft"})
    assert r.status_code == 200
    assert r.json()["assets_matched"] == 2 and r.json()["cves_last_30_days"] == 1

    r = await admin_client.post("/api/match-exclusions", json={"keyword": "  Microsoft ", "note": "Patch Tuesday"})
    assert r.status_code == 201 and r.json()["keyword"] == "microsoft" and r.json()["assets_matched"] == 2
    ex_id = r.json()["id"]
    assert (await admin_client.post("/api/match-exclusions", json={"keyword": "microsoft"})).status_code == 409
    assert (await reader_client.post("/api/match-exclusions", json={"keyword": "zoom"})).status_code == 403

    lst = (await reader_client.get("/api/match-exclusions")).json()
    assert [e["keyword"] for e in lst] == ["microsoft"]

    r = await admin_client.patch(f"/api/match-exclusions/{ex_id}", json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    assert (await reader_client.delete(f"/api/match-exclusions/{ex_id}")).status_code == 403
    assert (await admin_client.delete(f"/api/match-exclusions/{ex_id}")).status_code == 204
    assert (await db.execute(select(M.MatchExclusion))).scalars().all() == []
