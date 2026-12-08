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

Cost control (about 200 prompt tokens per CVE instead of ~2,000):
  * CVEs matching a match-exclusion keyword, or the Microsoft guardrail
    (AI_SCREEN_SKIP_MICROSOFT), are skipped with no AI call, and matching
    assets are never sent;
  * each CVE is sent with only its own candidate assets: assets sharing a
    product/vendor word or vendor family with the CVE, plus the nearest
    assets by embedding similarity (capped at AI_SCREEN_MAX_CANDIDATES);
  * a CVE with no candidate asset is marked screened with no AI call;
  * compact prompt, short descriptions, short JSON answer keys.
CVEs per call, CVEs per run and lookback are configurable; a Redis lock
stops overlapping runs.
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

# Same products the auto-pipeline guardrail holds for manual review, widened
# to all Microsoft products. Skipped by the scheduled AI check only.
MICROSOFT_GUARDRAIL = ["microsoft", "windows", "win32", "win64", "win10", "win11", "ms office"]

SYSTEM_PROMPT = """You are a vulnerability analyst for a managed SOC. For each CVE decide which of its candidate client assets it affects.
Rules:
- Same vendor is not enough; the vulnerable product or product family must be the asset.
- A plugin/application CVE does not affect a generic runtime or platform (PHP, Java, Docker, Nginx, WordPress core) unless that runtime itself is vulnerable.
- Generic asset names need clear evidence.
- v is "M" (clearly affected) or "U" (plausible, unclear). Omit assets that are not affected.
- c is confidence 0-1. w is a reason of at most 12 words.
Answer only JSON: {"r":[{"cve":"CVE-...","m":[{"a":"A3","v":"M","c":0.9,"w":"..."}]}]}
Include every CVE, with "m":[] when none is affected."""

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

@dataclass(eq=False)
class AssetRef:
    key: str                      # "A1"
    name: str
    owners: List[Tuple[str, str]] = field(default_factory=list)  # (client_id, client_name)
    tokens: set = field(default_factory=set)
    families: set = field(default_factory=set)
    embedding: Optional[list] = None


def _norm(name: str) -> str:
    return re.sub(r"\s+", " ", (name or "").strip().lower())


async def load_asset_catalog(db: AsyncSession, exclusions=None) -> List[AssetRef]:
    rows = (await db.execute(
        select(M.ClientAsset.asset_name, M.ClientAsset.embedding, M.Client.id, M.Client.name)
        .join(M.Client, M.Client.id == M.ClientAsset.client_id)
        .where(or_(M.ClientAsset.excluded.is_(False), M.ClientAsset.excluded.is_(None)))
        .order_by(M.ClientAsset.asset_name)
    )).all()
    by_name: Dict[str, AssetRef] = {}
    for asset_name, embedding, client_id, client_name in rows:
        k = _norm(asset_name)
        if not k or (exclusions and exclusions.asset_hit(asset_name)):
            continue
        ref = by_name.get(k)
        if not ref:
            name = asset_name.strip()
            toks = _tokens(name)
            ref = by_name[k] = AssetRef(
                key=f"A{len(by_name) + 1}", name=name, tokens=toks, families=_families(toks),
                embedding=list(embedding) if embedding is not None else None,
            )
        elif ref.embedding is None and embedding is not None:
            ref.embedding = list(embedding)
        if (client_id, client_name) not in ref.owners:
            ref.owners.append((client_id, client_name))
    return list(by_name.values())


def _clip(text: str, n: int) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= n else text[:n].rsplit(" ", 1)[0] + "…"


def _short_cpe(cpe: str) -> str:
    p = (cpe or "").split(":")
    if len(p) >= 6 and p[0] == "cpe":
        ver = p[5] if p[5] not in ("*", "-", "") else ""
        return " ".join(x for x in (p[3], p[4], ver) if x)
    return cpe or ""


def _cve_block(cve: M.CVE, candidates: List[AssetRef]) -> str:
    products = "; ".join(dict.fromkeys(str(x) for x in (cve.affected_products or []) if x)) or ""
    cpes = "; ".join(dict.fromkeys(_short_cpe(c) for c in (cve.cpe_strings or []) if c))
    parts = [cve.cve_ids, _clip(cve.title or "", 150)]
    if products:
        parts.append("products: " + _clip(products, 200))
    if cpes:
        parts.append("cpe: " + _clip(cpes, 200))
    parts.append(_clip(cve.description or "", 300))
    cand = "; ".join(f"{a.key}={a.name}" for a in candidates)
    return " | ".join(p for p in parts if p) + "\n  assets: " + cand


def build_prompt(items: List[Tuple[M.CVE, List[AssetRef]]]) -> str:
    return "\n".join(_cve_block(c, cands) for c, cands in items)


# ─── Candidate selection (local, free) ───────────────────────────────────────

_STOP = {
    "the", "and", "for", "with", "from", "before", "after", "through", "version", "versions",
    "server", "client", "service", "services", "software", "system", "systems", "application",
    "app", "web", "management", "manager", "enterprise", "edition", "suite", "platform",
    "cloud", "security", "network", "plugin", "module", "portal", "agent", "console", "pro",
    "free", "standard", "update", "core", "open", "source", "data", "file", "user", "admin",
    "inc", "ltd", "corp", "corporation", "company", "project", "community", "team",
}


def _tokens(text: str) -> set:
    toks = re.split(r"[^a-z0-9]+", (text or "").lower())
    return {t for t in toks if len(t) >= 3 and t not in _STOP and not t.isdigit()}


def _cve_tokens(cve: M.CVE) -> set:
    toks = set()
    for p in cve.affected_products or []:
        toks |= _tokens(str(p))
    for c in cve.cpe_strings or []:
        f = (c or "").split(":")
        if len(f) >= 5 and f[0] == "cpe":
            toks |= _tokens(f"{f[3]} {f[4]}")
            if len(f) >= 11:
                toks |= _tokens(f[10])  # target software, e.g. wordpress
    if not toks:                     # no structured data: fall back to the title
        toks = _tokens(cve.title or "")
    return toks


def _families(tokens: set) -> set:
    from services.matching.engine import VENDOR_FAMILIES
    out = set()
    joined = " " + " ".join(sorted(tokens)) + " "
    for i, fam in enumerate(VENDOR_FAMILIES):
        for kw in fam:
            kw = kw.lower()
            if (" " in kw and kw in joined) or kw in tokens:
                out.add(i)
                break
    return out


def _embed_texts(texts: List[str]):
    """CVE product embeddings, or None if the embedding model is unavailable."""
    try:
        from services.matching.semantic_matcher import embed, normalize_product
        return embed([normalize_product(t) for t in texts])
    except Exception as e:  # noqa: BLE001
        logger.debug("[AIScreen] embeddings unavailable: %s", e)
        return None


def select_candidates(cve: M.CVE, assets: List[AssetRef]) -> List[AssetRef]:
    """Assets worth asking the model about for this CVE (local, no API cost)."""
    limit = max(1, settings.AI_SCREEN_MAX_CANDIDATES)
    ctoks = _cve_tokens(cve)
    cfam = _families(ctoks)
    scored: Dict[str, float] = {}
    for a in assets:
        shared = len(ctoks & a.tokens)
        if shared:
            scored[a.key] = 10.0 + shared
        elif cfam and (cfam & a.families):
            scored[a.key] = 1.0

    k = settings.AI_SCREEN_SEMANTIC_CANDIDATES
    texts = [str(p) for p in (cve.affected_products or []) if p] or ([cve.title] if cve.title else [])
    with_emb = [a for a in assets if a.embedding is not None]
    if k > 0 and texts and with_emb:
        vecs = _embed_texts(texts)
        if vecs is not None:
            import numpy as np
            mat = np.asarray([a.embedding for a in with_emb], dtype=float)
            mat /= (np.linalg.norm(mat, axis=1, keepdims=True) + 1e-9)
            q = np.asarray(vecs, dtype=float)
            q /= (np.linalg.norm(q, axis=1, keepdims=True) + 1e-9)
            sims = (mat @ q.T).max(axis=1)
            for idx in np.argsort(-sims)[:k]:
                sim = float(sims[idx])
                if sim < settings.AI_SCREEN_SEMANTIC_MIN_SIM:
                    break
                key = with_emb[idx].key
                scored[key] = max(scored.get(key, 0.0), 5.0 + sim)

    by_key = {a.key: a for a in assets}
    ranked = sorted(scored.items(), key=lambda kv: -kv[1])[:limit]
    return [by_key[key] for key, _ in ranked]


_VERDICTS = {"M": "MATCHED", "MATCHED": "MATCHED", "U": "UNCERTAIN", "UNCERTAIN": "UNCERTAIN"}


def parse_response(raw: str, cve_ids: List[str], asset_keys) -> Dict[str, List[dict]]:
    """Map cve_ids -> [{asset, verdict, confidence, reason}]. Raises if the JSON is unusable.

    asset_keys is a set of allowed keys, or {cve_id: set} to allow only each
    CVE's own candidates. Accepts the compact keys (r/m/a/v/c/w) and the long
    ones (results/matches/asset/verdict/confidence/reason).
    """
    text = (raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(json)?|```$", "", text, flags=re.M).strip()
    data = json.loads(text)
    results = None
    if isinstance(data, dict):
        results = data.get("r", data.get("results"))
    if not isinstance(results, list):
        raise ValueError("response has no 'r' list")

    wanted = {c.upper(): c for c in cve_ids}
    out: Dict[str, List[dict]] = {}
    for item in results:
        if not isinstance(item, dict):
            continue
        cid = wanted.get(str(item.get("cve", "")).strip().upper())
        if not cid:
            continue
        allowed = asset_keys.get(cid, set()) if isinstance(asset_keys, dict) else asset_keys
        matches = []
        for m in item.get("m", item.get("matches")) or []:
            if not isinstance(m, dict):
                continue
            key = str(m.get("a", m.get("asset", ""))).strip().upper()
            if key not in allowed:
                continue
            verdict = _VERDICTS.get(str(m.get("v", m.get("verdict", "U"))).strip().upper())
            if not verdict:
                continue
            try:
                conf = max(0.0, min(float(m.get("c", m.get("confidence", 0.0))), 1.0))
            except (TypeError, ValueError):
                conf = 0.0
            matches.append({"asset": key, "verdict": verdict, "confidence": conf,
                            "reason": str(m.get("w", m.get("reason", "")))[:500]})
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
    from services.matching.exclusions import ExclusionSet, load_exclusions

    llm = llm or openai_json_call
    now = now or datetime.utcnow()
    stats = {"cves": 0, "screened": 0, "failed": 0, "calls": 0, "matches": 0,
             "excluded": 0, "no_candidates": 0, "sent_to_ai": 0, "candidates": 0,
             "alerts_labelled": 0, "alerts_created": 0, "prompt_tokens": 0, "completion_tokens": 0}

    cves = await select_pending_cves(db, now, settings.AI_SCREEN_MAX_CVES_PER_RUN)
    stats["cves"] = len(cves)
    if not cves:
        return stats

    exclusions = await load_exclusions(db, use_cache=False)
    if settings.AI_SCREEN_SKIP_MICROSOFT:
        exclusions = ExclusionSet(exclusions.keywords + MICROSOFT_GUARDRAIL)
    assets = await load_asset_catalog(db, exclusions)
    asset_by_key = {a.key: a for a in assets}
    model_used = (settings.AI_SCREEN_AZURE_DEPLOYMENT or settings.AZURE_OPENAI_DEPLOYMENT
                  if settings.AI_SCREEN_PROVIDER.lower() == "azure" else settings.AI_SCREEN_MODEL)

    # Assets named on existing alerts are always candidates, so the model
    # sees them before an alert is labelled NOT_MATCHED.
    by_norm = {_norm(a.name): a for a in assets}
    alert_assets: Dict[str, List[AssetRef]] = {}
    for cve_id, matched in (await db.execute(
        select(M.Alert.cve_id, M.Alert.matched_assets).where(M.Alert.cve_id.in_([c.id for c in cves]))
    )).all():
        for name in matched or []:
            ref = by_norm.get(_norm(name))
            if ref and ref not in alert_assets.setdefault(cve_id, []):
                alert_assets[cve_id].append(ref)

    # Local pass (free): exclusions and candidate selection.
    to_send: List[Tuple[M.CVE, List[AssetRef]]] = []
    for cve in cves:
        hit = exclusions.cve_hit(cve)
        if hit:
            cve.ai_screened_at = now
            cve.ai_screen_model = None
            cve.ai_screen_result = {"matches": [], "skipped": "excluded", "keyword": hit,
                                    "screened_at": now.isoformat() + "Z"}
            stats["excluded"] += 1
            continue
        cands = select_candidates(cve, assets) if assets else []
        for ref in alert_assets.get(cve.id, []):
            if ref not in cands:
                cands.append(ref)
        if not cands:
            # Nothing in the inventory is related: no AI call needed. Existing
            # alerts (if any) are left for the analyst.
            cve.ai_screened_at = now
            cve.ai_screen_model = None
            cve.ai_screen_result = {"matches": [], "candidates": 0, "assets_checked": len(assets),
                                    "screened_at": now.isoformat() + "Z"}
            stats["no_candidates"] += 1
            continue
        to_send.append((cve, cands))
    await db.commit()

    per_call = max(1, settings.AI_SCREEN_CVES_PER_CALL)
    for i in range(0, len(to_send), per_call):
        batch = to_send[i:i + per_call]
        ids = [c.cve_ids for c, _ in batch]
        allowed = {c.cve_ids: {a.key for a in cands} for c, cands in batch}
        stats["sent_to_ai"] += len(batch)
        stats["candidates"] += sum(len(c) for _, c in batch)
        parsed: Dict[str, List[dict]] = {}
        try:
            raw, model_used, usage = await llm(SYSTEM_PROMPT, build_prompt(batch))
            stats["calls"] += 1
            stats["prompt_tokens"] += usage.get("prompt_tokens", 0) or 0
            stats["completion_tokens"] += usage.get("completion_tokens", 0) or 0
            parsed = parse_response(raw, ids, allowed)
        except Exception as e:  # noqa: BLE001
            logger.error("[AIScreen] Batch %s failed: %s", ids, e)

        for cve, cands in batch:
            if cve.cve_ids not in parsed:      # call failed or model skipped it: retry next run
                cve.ai_screen_attempts = (cve.ai_screen_attempts or 0) + 1
                stats["failed"] += 1
                continue
            found = parsed[cve.cve_ids]
            labelled, created = await _apply_result(db, cve, found, asset_by_key, model_used, now,
                                                    candidates=len(cands))
            stats["screened"] += 1
            stats["matches"] += len(found)
            stats["alerts_labelled"] += labelled
            stats["alerts_created"] += created
        await db.commit()  # commit per batch so progress survives a crash

    stats["screened"] += stats["excluded"] + stats["no_candidates"]
    if stats["sent_to_ai"]:
        stats["prompt_tokens_per_cve"] = round(stats["prompt_tokens"] / stats["sent_to_ai"])
    logger.info("[AIScreen] %s", stats)
    return stats


async def _apply_result(db: AsyncSession, cve: M.CVE, matches: List[dict],
                        asset_by_key: Dict[str, AssetRef], model: str, now: datetime,
                        candidates: Optional[int] = None) -> Tuple[int, int]:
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
    cve.ai_screen_result = {"matches": enriched, "assets_checked": len(asset_by_key),
                            "candidates": candidates, "screened_at": now.isoformat() + "Z"}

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
