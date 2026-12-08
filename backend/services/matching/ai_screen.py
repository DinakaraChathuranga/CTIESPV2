"""
Scheduled AI screening of newly ingested CVEs against client assets.

Every few hours (AI_SCREEN_INTERVAL_HOURS, default 3) the CVEs ingested in
the last AI_SCREEN_LOOKBACK_DAYS that have not been screened yet are sent,
in batches, to a low-cost OpenAI model together with the de-duplicated list
of client assets. The model answers which assets each CVE affects.

Per CVE the verdict list is stored on ``cves.ai_screen_result`` and
``ai_screened_at`` is set, so a CVE is screened once (idempotent). Failed
CVEs are retried on later runs up to AI_SCREEN_MAX_ATTEMPTS.

Effects on alerts (never approves, rejects or emails anything):
  * an existing alert with no AI verdict gets MATCHED / NOT_MATCHED from the
    screening, labelled ai_verified_by="ai-screen";
  * a confident MATCHED for a client with no alert creates a pending alert
    (match_method="ai_screen") when AI_SCREEN_CREATE_ALERTS is on.

Cost control: CVEs per call, assets per call, CVEs per run and lookback are
all configurable; a Redis lock stops overlapping runs.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import settings
from models import db_models as M

logger = logging.getLogger(__name__)

SCREENER = "ai-screen"

SYSTEM_PROMPT = (
    "You are a senior vulnerability analyst for a managed SOC. You decide which "
    "client assets are affected by each CVE. Be strict: the same vendor is not "
    "enough, the exact product or product family must be affected. Return only JSON."
)

USER_PROMPT = """Client asset inventory (id: name):
{assets}

CVEs:
{cves}

For each CVE, list ONLY the assets from the inventory that the CVE affects or might affect.
Rules:
- Same vendor is not enough; the vulnerable product or product family must match the asset.
- An application/plugin CVE does not match a generic runtime (PHP, Java, Docker, Nginx) unless the runtime itself is vulnerable.
- Generic assets ("Microsoft 365", "Windows", "Cisco") need clear evidence.
- verdict MATCHED when clearly affected, UNCERTAIN when plausible but unclear. Leave out assets that are not affected.
- confidence is 0.0-1.0. reason is one short sentence.

Return JSON exactly like:
{{"results": [{{"cve": "CVE-2026-0001", "matches": [{{"asset": "A3", "verdict": "MATCHED", "confidence": 0.9, "reason": "..."}}]}}]}}
Include every CVE in "results", with "matches": [] when nothing is affected."""


# ─── LLM call ────────────────────────────────────────────────────────────────

LLMCall = Callable[[str, str], Awaitable[Tuple[str, str, dict]]]


async def openai_json_call(system: str, user: str) -> Tuple[str, str, dict]:
    """Returns (raw_json_text, model_used, usage). Falls back to a second model once."""
    import openai
    from openai import BadRequestError, NotFoundError, PermissionDeniedError

    if settings.AI_SCREEN_PROVIDER.lower() == "azure":
        if not settings.AZURE_OPENAI_API_KEY:
            raise RuntimeError("AZURE_OPENAI_API_KEY is not configured")
        client = openai.AsyncAzureOpenAI(
            azure_endpoint=settings.AZURE_OPENAI_ENDPOINT,
            api_key=settings.AZURE_OPENAI_API_KEY,
            api_version=settings.AZURE_OPENAI_API_VERSION,
            timeout=120, max_retries=2,
        )
        primary = settings.AI_SCREEN_AZURE_DEPLOYMENT or settings.AZURE_OPENAI_DEPLOYMENT
        fallback = settings.AZURE_OPENAI_DEPLOYMENT
    else:
        if not settings.OPENAI_API_KEY:
            raise RuntimeError("OPENAI_API_KEY is not configured")
        client = openai.AsyncOpenAI(api_key=settings.OPENAI_API_KEY, timeout=120, max_retries=2)
        primary = settings.AI_SCREEN_MODEL
        fallback = settings.AI_SCREEN_FALLBACK_MODEL or settings.OPENAI_MODEL

    async def _call(model: str, effort: Optional[str]):
        kwargs = dict(
            model=model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            response_format={"type": "json_object"},
            max_completion_tokens=6000,
        )
        if effort:
            kwargs["reasoning_effort"] = effort
        resp = await client.chat.completions.create(**kwargs)
        usage = {}
        if getattr(resp, "usage", None):
            usage = {"prompt_tokens": resp.usage.prompt_tokens, "completion_tokens": resp.usage.completion_tokens}
        return resp.choices[0].message.content or "", resp.model or model, usage

    try:
        return await _call(primary, settings.AI_SCREEN_REASONING_EFFORT or None)
    except (BadRequestError, NotFoundError, PermissionDeniedError) as e:
        if not fallback or fallback == primary:
            raise
        logger.warning("[AIScreen] Model %s rejected (%s); falling back to %s", primary, e, fallback)
        return await _call(fallback, None)


# ─── Helpers ─────────────────────────────────────────────────────────────────

@dataclass
class AssetRef:
    key: str                      # "A1"
    name: str
    owners: List[Tuple[str, str]] = field(default_factory=list)  # (client_id, client_name)


def _norm(name: str) -> str:
    return re.sub(r"\s+", " ", (name or "").strip().lower())


async def load_asset_catalog(db: AsyncSession) -> List[AssetRef]:
    rows = (await db.execute(
        select(M.ClientAsset.asset_name, M.Client.id, M.Client.name)
        .join(M.Client, M.Client.id == M.ClientAsset.client_id)
        .where(or_(M.ClientAsset.excluded.is_(False), M.ClientAsset.excluded.is_(None)))
        .order_by(M.ClientAsset.asset_name)
    )).all()
    by_name: Dict[str, AssetRef] = {}
    for asset_name, client_id, client_name in rows:
        k = _norm(asset_name)
        if not k:
            continue
        ref = by_name.get(k)
        if not ref:
            ref = by_name[k] = AssetRef(key=f"A{len(by_name) + 1}", name=asset_name.strip())
        if (client_id, client_name) not in ref.owners:
            ref.owners.append((client_id, client_name))
    return list(by_name.values())


def _cve_block(cve: M.CVE) -> str:
    def lst(v, n):
        return ", ".join(str(x) for x in (v or [])[:n] if x) or "not specified"
    return (
        f"- {cve.cve_ids}\n"
        f"  Title: {(cve.title or '')[:300]}\n"
        f"  Affected products: {lst(cve.affected_products, 20)}\n"
        f"  CPEs: {lst(cve.cpe_strings, 15)}\n"
        f"  Description: {(cve.description or '')[:800]}"
    )


def build_prompt(cves: List[M.CVE], assets: List[AssetRef]) -> str:
    return USER_PROMPT.format(
        assets="\n".join(f"{a.key}: {a.name}" for a in assets),
        cves="\n".join(_cve_block(c) for c in cves),
    )


def parse_response(raw: str, cve_ids: List[str], asset_keys: set) -> Dict[str, List[dict]]:
    """Map cve_ids -> [{asset, verdict, confidence, reason}]. Raises if the JSON is unusable."""
    text = (raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(json)?|```$", "", text, flags=re.M).strip()
    data = json.loads(text)
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise ValueError("response has no 'results' list")

    wanted = {c.upper(): c for c in cve_ids}
    out: Dict[str, List[dict]] = {}
    for item in results:
        if not isinstance(item, dict):
            continue
        cid = wanted.get(str(item.get("cve", "")).strip().upper())
        if not cid:
            continue
        matches = []
        for m in item.get("matches") or []:
            if not isinstance(m, dict):
                continue
            key = str(m.get("asset", "")).strip().upper()
            if key not in asset_keys:
                continue
            verdict = str(m.get("verdict", "UNCERTAIN")).strip().upper()
            if verdict not in ("MATCHED", "UNCERTAIN"):
                continue
            try:
                conf = max(0.0, min(float(m.get("confidence", 0.0)), 1.0))
            except (TypeError, ValueError):
                conf = 0.0
            matches.append({"asset": key, "verdict": verdict, "confidence": conf,
                            "reason": str(m.get("reason", ""))[:500]})
        out[cid] = matches
    return out


# ─── Main entry point ────────────────────────────────────────────────────────

async def select_pending_cves(db: AsyncSession, now: datetime, limit: int) -> List[M.CVE]:
    since = now - timedelta(days=settings.AI_SCREEN_LOOKBACK_DAYS)
    return list((await db.execute(
        select(M.CVE)
        .where(
            M.CVE.ai_screened_at.is_(None),
            M.CVE.ai_screen_attempts < settings.AI_SCREEN_MAX_ATTEMPTS,
            M.CVE.date_added >= since,
        )
        .order_by(M.CVE.date_added.asc())
        .limit(limit)
    )).scalars().all())


async def screen_new_cves(db: AsyncSession, llm: Optional[LLMCall] = None,
                          now: Optional[datetime] = None) -> dict:
    llm = llm or openai_json_call
    now = now or datetime.utcnow()
    stats = {"cves": 0, "screened": 0, "failed": 0, "calls": 0, "matches": 0,
             "alerts_labelled": 0, "alerts_created": 0, "prompt_tokens": 0, "completion_tokens": 0}

    cves = await select_pending_cves(db, now, settings.AI_SCREEN_MAX_CVES_PER_RUN)
    stats["cves"] = len(cves)
    if not cves:
        return stats

    assets = await load_asset_catalog(db)
    if not assets:
        logger.info("[AIScreen] No client assets; nothing to screen against")
        return stats
    asset_by_key = {a.key: a for a in assets}

    per_call = max(1, settings.AI_SCREEN_CVES_PER_CALL)
    asset_chunk = max(1, settings.AI_SCREEN_ASSETS_PER_CALL)
    model_used = (settings.AI_SCREEN_AZURE_DEPLOYMENT or settings.AZURE_OPENAI_DEPLOYMENT
                  if settings.AI_SCREEN_PROVIDER.lower() == "azure" else settings.AI_SCREEN_MODEL)

    for i in range(0, len(cves), per_call):
        batch = cves[i:i + per_call]
        ids = [c.cve_ids for c in batch]
        found: Dict[str, List[dict]] = {cid: [] for cid in ids}
        failed: set = set()

        for j in range(0, len(assets), asset_chunk):
            chunk = assets[j:j + asset_chunk]
            try:
                raw, model_used, usage = await llm(SYSTEM_PROMPT, build_prompt(batch, chunk))
                stats["calls"] += 1
                stats["prompt_tokens"] += usage.get("prompt_tokens", 0) or 0
                stats["completion_tokens"] += usage.get("completion_tokens", 0) or 0
                parsed = parse_response(raw, ids, {a.key for a in chunk})
            except Exception as e:  # noqa: BLE001
                logger.error("[AIScreen] Batch %s failed: %s", ids, e)
                failed.update(ids)
                break
            for cid in ids:
                if cid not in parsed:
                    failed.add(cid)          # model skipped it: retry next run
                else:
                    found[cid].extend(parsed[cid])

        for cve in batch:
            if cve.cve_ids in failed:
                cve.ai_screen_attempts = (cve.ai_screen_attempts or 0) + 1
                stats["failed"] += 1
                continue
            labelled, created = await _apply_result(db, cve, found[cve.cve_ids], asset_by_key, model_used, now)
            stats["screened"] += 1
            stats["matches"] += len(found[cve.cve_ids])
            stats["alerts_labelled"] += labelled
            stats["alerts_created"] += created
        await db.commit()  # commit per batch so progress survives a crash

    logger.info("[AIScreen] %s", stats)
    return stats


async def _apply_result(db: AsyncSession, cve: M.CVE, matches: List[dict],
                        asset_by_key: Dict[str, AssetRef], model: str, now: datetime) -> Tuple[int, int]:
    # Best verdict per client
    enriched, per_client = [], {}
    for m in matches:
        ref = asset_by_key[m["asset"]]
        enriched.append({**m, "asset_name": ref.name, "clients": [n for _, n in ref.owners]})
        for client_id, _ in ref.owners:
            prev = per_client.get(client_id)
            rank = (m["verdict"] == "MATCHED", m["confidence"])
            if not prev or rank > (prev["verdict"] == "MATCHED", prev["confidence"]):
                per_client[client_id] = {**m, "asset_name": ref.name}

    cve.ai_screened_at = now
    cve.ai_screen_model = model
    cve.ai_screen_result = {"matches": enriched, "assets_checked": len(asset_by_key), "screened_at": now.isoformat() + "Z"}

    existing = {a.client_id: a for a in (await db.execute(
        select(M.Alert).where(M.Alert.cve_id == cve.id)
    )).scalars().all()}

    labelled = created = 0
    min_conf = settings.AI_SCREEN_MIN_CONFIDENCE

    for client_id, alert in existing.items():
        if alert.ai_verdict:          # never overwrite an analyst/manual verification
            continue
        hit = per_client.get(client_id)
        if hit and hit["verdict"] == "MATCHED" and hit["confidence"] >= min_conf:
            verdict, conf, reason = "MATCHED", hit["confidence"], f"{hit['asset_name']}: {hit['reason']}"
        elif hit:
            verdict, conf, reason = "UNCERTAIN", hit["confidence"], f"{hit['asset_name']}: {hit['reason']}"
        else:
            verdict, conf = "NOT_MATCHED", 0.0
            reason = "Scheduled AI screening found none of this client's assets affected."
        alert.ai_verdict = verdict
        alert.ai_confidence = conf
        alert.ai_reason = reason[:1000]
        alert.ai_recommended_action = "Analyst review required before approval."
        alert.ai_verified_at = now
        alert.ai_verified_by = SCREENER
        alert.ai_model = model
        labelled += 1

    if settings.AI_SCREEN_CREATE_ALERTS:
        for client_id, hit in per_client.items():
            if client_id in existing or hit["verdict"] != "MATCHED" or hit["confidence"] < min_conf:
                continue
            db.add(M.Alert(
                cve_id=cve.id, client_id=client_id, status="pending",
                match_method="ai_screen", match_score=hit["confidence"],
                raw_match_score=hit["confidence"], match_decision="ai_screen_match",
                match_reason=f"AI screening: {hit['reason']}"[:1000],
                matched_assets=[hit["asset_name"]], matched_cpes=[],
                ai_verdict="MATCHED", ai_confidence=hit["confidence"],
                ai_reason=f"{hit['asset_name']}: {hit['reason']}"[:1000],
                ai_recommended_action="Analyst review required before approval.",
                ai_verified_at=now, ai_verified_by=SCREENER, ai_model=model,
                batch_label=f"AI SCREEN {now.strftime('%Y-%m-%d %H:%M')} UTC",
            ))
            created += 1
    return labelled, created
