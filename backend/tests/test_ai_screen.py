import json
import re
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from core.config import settings
from models import db_models as M
from services.matching import ai_screen
from tests.factories import make_alert, make_client, make_cve


class FakeLLM:
    """Answers based on a {cve_id: {asset_name: (verdict, conf)}} table."""

    def __init__(self, table, fail=False):
        self.table, self.fail, self.calls = table, fail, []

    async def __call__(self, system, user):
        self.calls.append(user)
        if self.fail:
            raise RuntimeError("quota exceeded")
        results, current = [], None
        for line in user.splitlines():
            m = re.match(r"^(CVE-[\d-]+) \|", line)
            if m:
                current = {"cve": m.group(1), "m": []}
                results.append(current)
            elif line.strip().startswith("assets:") and current:
                inventory = {}
                for pair in line.split("assets:", 1)[1].split(";"):
                    if "=" in pair:
                        k, v = pair.strip().split("=", 1)
                        inventory[v.strip()] = k.strip()
                for name, (v, c) in self.table.get(current["cve"], {}).items():
                    if name in inventory:
                        current["m"].append({"a": inventory[name], "v": v[0], "c": c, "w": f"{name} affected"})
        return json.dumps({"r": results}), "fake-model", {"prompt_tokens": 100, "completion_tokens": 10}


@pytest.fixture(autouse=True)
def _cfg(monkeypatch):
    monkeypatch.setattr(settings, "AI_SCREEN_CREATE_ALERTS", True)
    monkeypatch.setattr(settings, "AI_SCREEN_LOOKBACK_DAYS", 3)
    monkeypatch.setattr(settings, "AI_SCREEN_MIN_CONFIDENCE", 0.7)
    monkeypatch.setattr(settings, "AI_SCREEN_CVES_PER_CALL", 10)
    monkeypatch.setattr(settings, "AI_SCREEN_MAX_CANDIDATES", 25)
    monkeypatch.setattr(settings, "AI_SCREEN_SEMANTIC_CANDIDATES", 0)


async def test_screens_new_cves_and_creates_missed_alert(db):
    acme = await make_client(db, name="Acme", assets=("FortiOS 7.2", "Exchange Server"))
    beta = await make_client(db, name="Beta", email="b@b.test", assets=("fortios 7.2",))  # same asset, other case
    cve = await make_cve(db, cve_ids="CVE-2026-1111")
    llm = FakeLLM({"CVE-2026-1111": {"FortiOS 7.2": ("MATCHED", 0.92)}})

    stats = await ai_screen.screen_new_cves(db, llm=llm)

    assert stats["screened"] == 1 and stats["alerts_created"] == 2
    assert len(llm.calls) == 1
    assert llm.calls[0].count("FortiOS 7.2") + llm.calls[0].count("fortios 7.2") == 1  # deduplicated
    db.expunge_all()
    fresh = await db.get(M.CVE, cve.id)
    assert fresh.ai_screened_at is not None and fresh.ai_screen_model == "fake-model"
    assert fresh.ai_screen_result["matches"][0]["asset_name"].lower() == "fortios 7.2"
    alerts = (await db.execute(select(M.Alert))).scalars().all()
    assert {a.client_id for a in alerts} == {acme.id, beta.id}
    assert all(a.status == "pending" and a.match_method == "ai_screen" and a.ai_verdict == "MATCHED" for a in alerts)


async def test_idempotent_second_run_does_nothing(db):
    await make_client(db)
    await make_cve(db, cve_ids="CVE-2026-2222")
    llm = FakeLLM({"CVE-2026-2222": {"FortiOS": ("MATCHED", 0.9)}})
    await ai_screen.screen_new_cves(db, llm=llm)
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert stats["cves"] == 0 and len(llm.calls) == 1
    assert len((await db.execute(select(M.Alert))).scalars().all()) == 1


async def test_labels_existing_alerts_without_overwriting_manual(db):
    acme = await make_client(db, name="Acme", assets=("FortiOS",))
    beta = await make_client(db, name="Beta", email="b@b.test", assets=("Exchange Server",))
    gamma = await make_client(db, name="Gamma", email="g@g.test", assets=("Exchange Server",))
    cve = await make_cve(db, cve_ids="CVE-2026-3333")
    a_acme = await make_alert(db, cve, acme)
    a_beta = await make_alert(db, cve, beta)                            # engine false positive
    a_gamma = await make_alert(db, cve, gamma, ai_verdict="MATCHED", ai_verified_by="analyst")
    llm = FakeLLM({"CVE-2026-3333": {"FortiOS": ("MATCHED", 0.95)}})

    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert stats["alerts_labelled"] == 2 and stats["alerts_created"] == 0
    db.expunge_all()
    assert (await db.get(M.Alert, a_acme.id)).ai_verdict == "MATCHED"
    b = await db.get(M.Alert, a_beta.id)
    assert b.ai_verdict == "NOT_MATCHED" and b.ai_verified_by == "ai-screen" and b.status == "pending"
    g = await db.get(M.Alert, a_gamma.id)
    assert g.ai_verdict == "MATCHED" and g.ai_verified_by == "analyst"


async def test_low_confidence_and_uncertain_do_not_create_alerts(db):
    await make_client(db, assets=("FortiOS", "FortiGate"))
    await make_cve(db, cve_ids="CVE-2026-4444")
    llm = FakeLLM({"CVE-2026-4444": {"FortiOS": ("MATCHED", 0.4), "FortiGate": ("UNCERTAIN", 0.9)}})
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert stats["screened"] == 1 and stats["alerts_created"] == 0


async def test_create_alerts_can_be_disabled(db, monkeypatch):
    monkeypatch.setattr(settings, "AI_SCREEN_CREATE_ALERTS", False)
    await make_client(db)
    await make_cve(db, cve_ids="CVE-2026-5555")
    stats = await ai_screen.screen_new_cves(db, llm=FakeLLM({"CVE-2026-5555": {"FortiOS": ("MATCHED", 0.9)}}))
    assert stats["screened"] == 1 and stats["alerts_created"] == 0


async def test_failure_counts_attempts_and_stops_after_max(db, monkeypatch):
    monkeypatch.setattr(settings, "AI_SCREEN_MAX_ATTEMPTS", 2)
    await make_client(db)
    cve = await make_cve(db, cve_ids="CVE-2026-6666")
    bad = FakeLLM({}, fail=True)
    for _ in range(3):
        await ai_screen.screen_new_cves(db, llm=bad)
    assert len(bad.calls) == 2  # third run skips: attempts exhausted
    db.expunge_all()
    fresh = await db.get(M.CVE, cve.id)
    assert fresh.ai_screened_at is None and fresh.ai_screen_attempts == 2


async def test_old_cves_are_not_screened(db):
    await make_client(db)
    await make_cve(db, cve_ids="CVE-2020-0001", date_added=datetime.utcnow() - timedelta(days=10))
    llm = FakeLLM({})
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert stats["cves"] == 0 and llm.calls == []


async def test_batching_cves(db, monkeypatch):
    monkeypatch.setattr(settings, "AI_SCREEN_CVES_PER_CALL", 2)
    await make_client(db, assets=("FortiOS", "FortiGate 60F", "Apache Tomcat"))
    for n in range(5):
        await make_cve(db, cve_ids=f"CVE-2026-700{n}")
    llm = FakeLLM({"CVE-2026-7004": {"FortiOS": ("MATCHED", 0.9)}})
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert len(llm.calls) == 3 and stats["screened"] == 5 and stats["alerts_created"] == 1


async def test_only_candidate_assets_are_sent(db):
    await make_client(db, assets=("FortiOS 7.2", "FortiAnalyzer", "Apache Tomcat", "SAP HANA", "Zoom"))
    await make_cve(db, cve_ids="CVE-2026-7100", affected_products=["Fortinet FortiOS"])
    llm = FakeLLM({})
    await ai_screen.screen_new_cves(db, llm=llm)
    sent = llm.calls[0]
    assert "FortiOS 7.2" in sent            # shared product word
    assert "FortiAnalyzer" in sent          # same vendor family
    assert "Tomcat" not in sent and "HANA" not in sent and "Zoom" not in sent


async def test_cve_without_candidates_is_screened_without_ai_call(db):
    await make_client(db, assets=("Apache Tomcat",))
    cve = await make_cve(db, cve_ids="CVE-2026-7200", title="Bug in Acme Widget",
                         affected_products=["acmesoft widgetpro"])
    llm = FakeLLM({})
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert llm.calls == [] and stats["no_candidates"] == 1 and stats["screened"] == 1
    db.expunge_all()
    fresh = await db.get(M.CVE, cve.id)
    assert fresh.ai_screened_at is not None and fresh.ai_screen_result["candidates"] == 0


async def test_semantic_neighbours_are_added(db, monkeypatch):
    monkeypatch.setattr(settings, "AI_SCREEN_SEMANTIC_CANDIDATES", 1)
    c = await make_client(db, assets=())
    db.add(M.ClientAsset(client_id=c.id, asset_name="Struts Web Framework", embedding=[1.0] + [0.0] * 767))
    db.add(M.ClientAsset(client_id=c.id, asset_name="Zoom", embedding=[0.0, 1.0] + [0.0] * 766))
    await db.commit()
    await make_cve(db, cve_ids="CVE-2026-7300", affected_products=["apache struts2"])
    monkeypatch.setattr(ai_screen, "_embed_texts", lambda texts: [[1.0] + [0.0] * 767])
    llm = FakeLLM({})
    await ai_screen.screen_new_cves(db, llm=llm)
    assert "Struts Web Framework" in llm.calls[0] and "Zoom" not in llm.calls[0]


async def test_excluded_keyword_skips_cve_and_assets(db):
    db.add(M.MatchExclusion(keyword="microsoft"))
    db.add(M.MatchExclusion(keyword="windows"))
    await db.commit()
    await make_client(db, assets=("Microsoft Exchange Server", "Windows Server 2019", "FortiOS"))
    ms = await make_cve(db, cve_ids="CVE-2026-7400", affected_products=["Microsoft Exchange Server"])
    win = await make_cve(db, cve_ids="CVE-2026-7401", affected_products=[],
                         cpe_strings=["cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*"])
    await make_cve(db, cve_ids="CVE-2026-7402")  # FortiOS
    llm = FakeLLM({})
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert stats["excluded"] == 2 and len(llm.calls) == 1
    assert "CVE-2026-7400" not in llm.calls[0] and "Exchange" not in llm.calls[0]
    db.expunge_all()
    fresh = await db.get(M.CVE, ms.id)
    assert fresh.ai_screened_at is not None and fresh.ai_screen_result["keyword"] == "microsoft"
    assert (await db.get(M.CVE, win.id)).ai_screen_result["skipped"] == "excluded"


def test_prompt_is_compact():
    cve = M.CVE(cve_ids="CVE-2026-1", title="T" * 500, description="word " * 400,
                affected_products=["Fortinet FortiOS"] * 3,
                cpe_strings=["cpe:2.3:o:fortinet:fortios:7.2.0:*:*:*:*:*:*:*"])
    refs = [ai_screen.AssetRef(key=f"A{i}", name=f"FortiOS {i}") for i in range(10)]
    prompt = ai_screen.build_prompt([(cve, refs)])
    assert len(prompt) < 1000
    assert prompt.count("Fortinet FortiOS") == 1 and "fortinet fortios 7.2.0" in prompt


async def test_excluded_assets_are_not_sent(db):
    c = await make_client(db, assets=())
    db.add(M.ClientAsset(client_id=c.id, asset_name="Secret Legacy App", excluded=True))
    db.add(M.ClientAsset(client_id=c.id, asset_name="FortiOS"))
    await db.commit()
    await make_cve(db, cve_ids="CVE-2026-8888")
    llm = FakeLLM({})
    await ai_screen.screen_new_cves(db, llm=llm)
    assert "Secret Legacy App" not in llm.calls[0] and "FortiOS" in llm.calls[0]


def test_parse_response_ignores_unknown_assets_and_cves():
    compact = json.dumps({"r": [{"cve": "CVE-2026-1", "m": [{"a": "A1", "v": "U", "c": 0.5, "w": "x"}]}]})
    assert ai_screen.parse_response(compact, ["CVE-2026-1"], {"CVE-2026-1": {"A1"}})["CVE-2026-1"][0]["verdict"] == "UNCERTAIN"
    assert ai_screen.parse_response(compact, ["CVE-2026-1"], {"CVE-2026-1": {"A2"}})["CVE-2026-1"] == []
    raw = json.dumps({"results": [
        {"cve": "cve-2026-1", "matches": [
            {"asset": "A1", "verdict": "MATCHED", "confidence": 2},
            {"asset": "A99", "verdict": "MATCHED", "confidence": 0.9},
            {"asset": "A2", "verdict": "NOT_MATCHED", "confidence": 0.9},
        ]},
        {"cve": "CVE-9999-0", "matches": []},
    ]})
    out = ai_screen.parse_response(raw, ["CVE-2026-1"], {"A1", "A2"})
    assert out == {"CVE-2026-1": [{"asset": "A1", "verdict": "MATCHED", "confidence": 1.0, "reason": ""}]}
    with pytest.raises(Exception):
        ai_screen.parse_response("not json", ["CVE-2026-1"], {"A1"})


async def test_status_and_run_endpoints(admin_client, reader_client, _no_celery):
    r = await reader_client.get("/api/system/ai-screen/status")
    assert r.status_code == 200 and r.json()["interval_hours"] == settings.AI_SCREEN_INTERVAL_HOURS
    assert (await reader_client.post("/api/system/ai-screen/run")).status_code == 403
    assert (await admin_client.post("/api/system/ai-screen/run")).status_code == 200
    assert _no_celery[-1][0] == "ai_screen_cves_task"


def test_beat_runs_every_three_hours():
    from workers.celery_app import app
    entry = app.conf.beat_schedule["ai-screen-new-cves"]
    assert entry["task"] == "workers.tasks.ai_screen_cves_task"
    assert entry["schedule"].hour == {0, 3, 6, 9, 12, 15, 18, 21}


async def test_cve_missing_from_answer_is_retried_later(db):
    await make_client(db)
    a = await make_cve(db, cve_ids="CVE-2026-9001")
    b = await make_cve(db, cve_ids="CVE-2026-9002")

    async def partial(system, user):
        return json.dumps({"results": [{"cve": "CVE-2026-9001", "matches": []}]}), "m", {}

    stats = await ai_screen.screen_new_cves(db, llm=partial)
    assert stats["screened"] == 1 and stats["failed"] == 1
    db.expunge_all()
    assert (await db.get(M.CVE, a.id)).ai_screened_at is not None
    fresh_b = await db.get(M.CVE, b.id)
    assert fresh_b.ai_screened_at is None and fresh_b.ai_screen_attempts == 1


async def test_openai_call_uses_cheap_model_and_falls_back(monkeypatch):
    import httpx
    import openai

    monkeypatch.setattr(settings, "OPENAI_API_KEY", "sk-test")
    monkeypatch.setattr(settings, "AI_SCREEN_MODEL", "cheap-model")
    monkeypatch.setattr(settings, "AI_SCREEN_REASONING_EFFORT", "low")
    monkeypatch.setattr(settings, "AI_SCREEN_FALLBACK_MODEL", "fallback-model")
    seen = []

    class Msg: content = '{"results": []}'
    class Choice: message = Msg()
    class Resp:
        choices = [Choice()]
        usage = None
        def __init__(self, model): self.model = model

    class Completions:
        async def create(self, **kw):
            seen.append(kw)
            if kw["model"] == "cheap-model":
                req = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")
                raise openai.NotFoundError("model not found", response=httpx.Response(404, request=req), body=None)
            return Resp(kw["model"])

    class FakeClient:
        def __init__(self, **kw):
            self.chat = type("C", (), {"completions": Completions()})()

    monkeypatch.setattr(openai, "AsyncOpenAI", FakeClient)
    raw, model, _ = await ai_screen.openai_json_call("s", "u")
    assert model == "fallback-model" and raw == '{"results": []}'
    assert seen[0]["reasoning_effort"] == "low" and "temperature" not in seen[0]
    assert "reasoning_effort" not in seen[1]


async def test_azure_provider_uses_deployment(monkeypatch):
    import openai

    monkeypatch.setattr(settings, "AI_SCREEN_PROVIDER", "azure")
    monkeypatch.setattr(settings, "AZURE_OPENAI_API_KEY", "k")
    monkeypatch.setattr(settings, "AZURE_OPENAI_ENDPOINT", "https://x.openai.azure.com")
    monkeypatch.setattr(settings, "AI_SCREEN_AZURE_DEPLOYMENT", "cheap-deploy")
    monkeypatch.setattr(settings, "AI_SCREEN_REASONING_EFFORT", "")
    seen, init = [], []

    class Msg: content = '{"results": []}'
    class Choice: message = Msg()
    class Resp:
        choices = [Choice()]
        usage = None
        model = "cheap-deploy"

    class Completions:
        async def create(self, **kw):
            seen.append(kw)
            return Resp()

    class FakeAzure:
        def __init__(self, **kw):
            init.append(kw)
            self.chat = type("C", (), {"completions": Completions()})()

    monkeypatch.setattr(openai, "AsyncAzureOpenAI", FakeAzure)
    _, model, _ = await ai_screen.openai_json_call("s", "u")
    assert model == "cheap-deploy" and seen[0]["model"] == "cheap-deploy"
    assert "reasoning_effort" not in seen[0] and init[0]["azure_endpoint"].startswith("https://")


async def test_microsoft_guardrail_applies_to_ai_check_only(db, monkeypatch):
    from services.matching.engine import match_cve_to_clients

    await make_client(db, assets=("Microsoft Exchange Server", "FortiOS"))
    ms = await make_cve(db, cve_ids="CVE-2026-7500", affected_products=[],
                        cpe_strings=["cpe:2.3:a:microsoft:exchange_server:2019:*:*:*:*:*:*:*"])
    await make_cve(db, cve_ids="CVE-2026-7501")
    llm = FakeLLM({})
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert stats["excluded"] == 1 and "Exchange" not in llm.calls[0]
    # Local matching still matches the Microsoft CVE: no global exclusion.
    assert (await match_cve_to_clients(ms, db))[0].matched_assets == ["Microsoft Exchange Server"]


async def test_microsoft_guardrail_can_be_switched_off(db, monkeypatch):
    monkeypatch.setattr(settings, "AI_SCREEN_SKIP_MICROSOFT", False)
    await make_client(db, assets=("Microsoft Exchange Server",))
    await make_cve(db, cve_ids="CVE-2026-7600", affected_products=["Microsoft Exchange Server"])
    llm = FakeLLM({})
    stats = await ai_screen.screen_new_cves(db, llm=llm)
    assert stats["excluded"] == 0 and "Exchange" in llm.calls[0]
