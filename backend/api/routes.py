# api/routes.py
import asyncio
import copy
import csv
import io
import logging
import os
import re
import secrets
import smtplib
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from html import escape
from typing import Optional, List

import httpx
import redis
from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Query, UploadFile, File
from fastapi.responses import FileResponse
from sqlalchemy import case, desc, func, select, cast, String, or_
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import require_admin, require_reader
from core.config import settings
from core.database import get_db
from models import db_models as M
from models import schemas as S
from services.ingestion.normalizer import NormalizedCVE, upsert_cves
from services.reporting.rag_store import add_sample_report
from workers.tasks import (
    ai_screen_cves_task,
    embed_assets_task,
    generate_report_task,
    poll_cisa_task,
    poll_epss_task,
    poll_nvd_task,
    poll_rss_task,
)

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════════════
# Helper functions
# ═══════════════════════════════════════════════════════════════════════════════

def _safe_score(score) -> float:
    try:
        return round(max(0.0, min(float(score or 0), 1.0)), 4)
    except Exception:
        return 0.0


def _append_note(existing: Optional[str], new_note: str) -> str:
    if existing:
        return f"{new_note}\n\n{existing}"
    return new_note


def _get_optional_attr(obj, attr: str, default=None):
    return getattr(obj, attr, default)


# Verdicts that count as a passed AI verification. Compare exactly: a substring
# test ("MATCH" in verdict) also accepted NOT_MATCHED and let rejected matches
# through the approval guardrail.
_PASSING_VERDICTS = {"MATCHED", "APPROVED"}


def _verdict_passes(verdict: Optional[str]) -> bool:
    return (verdict or "").strip().upper() in _PASSING_VERDICTS


# Alerts created by an AI asset check carry the AI confidence as match_score,
# so the 95% similarity gate doesn't apply to them.
_SCORE_GATE_EXEMPT = {"ai_asset_match", "ai_screen"}


_SEV_RANK = case(
    (M.CVE.severity == "CRITICAL", 4),
    (M.CVE.severity == "HIGH", 3),
    (M.CVE.severity == "MEDIUM", 2),
    (M.CVE.severity == "LOW", 1),
    else_=0,
)


# ═══════════════════════════════════════════════════════════════════════════════
# CLIENTS
# ═══════════════════════════════════════════════════════════════════════════════

clients_router = APIRouter(prefix="/clients", tags=["Clients"])


@clients_router.get("", response_model=List[S.ClientOut])
async def list_clients(
    search: Optional[str] = None,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    List clients.

    Optional search checks:
    - client name
    - company
    - email
    - asset name
    - CPE string
    """
    q = select(M.Client)

    if search:
        like = f"%{search.strip()}%"
        q = (
            q.join(M.Client.assets, isouter=True)
            .where(
                or_(
                    M.Client.name.ilike(like),
                    M.Client.email.ilike(like),
                    M.Client.company.ilike(like),
                    M.ClientAsset.asset_name.ilike(like),
                    M.ClientAsset.cpe_string.ilike(like),
                )
            )
        )

    q = q.order_by(M.Client.name)
    result = await db.execute(q)
    return result.scalars().unique().all()


@clients_router.post("", response_model=S.ClientOut, status_code=201)
async def create_client(
    body: S.ClientCreate,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    client = M.Client(**body.model_dump())
    db.add(client)
    await db.commit()
    await db.refresh(client)
    return client


@clients_router.get("/{client_id}", response_model=S.ClientOut)
async def get_client(
    client_id: str,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    client = await db.get(M.Client, client_id)
    if not client:
        raise HTTPException(404, "Client not found")
    return client


@clients_router.put("/{client_id}", response_model=S.ClientOut)
async def update_client(
    client_id: str,
    body: S.ClientUpdate,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    client = await db.get(M.Client, client_id)
    if not client:
        raise HTTPException(404, "Client not found")

    for key, value in body.model_dump().items():
        setattr(client, key, value)

    await db.commit()
    await db.refresh(client)
    return client


@clients_router.delete("/{client_id}", status_code=204)
async def delete_client(
    client_id: str,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    client = await db.get(M.Client, client_id)
    if not client:
        raise HTTPException(404, "Client not found")

    # Collect generated report files first so they can be removed from disk
    # once the DB rows are gone (alerts/reports cascade at the DB level).
    report_paths = (await db.execute(
        select(M.Report.pdf_path).where(M.Report.client_id == client_id)
    )).scalars().all()

    client_name = client.name
    await db.delete(client)
    await db.commit()

    removed = _remove_report_files(report_paths)
    logger.info(
        "[Clients] Deleted client %s (%s) with its assets, alerts and reports; %d report file(s) removed",
        client_name, client_id, removed,
    )


def _remove_report_files(paths) -> int:
    """Delete generated report files, only if they live inside REPORT_OUTPUT_DIR."""
    base = os.path.realpath(settings.REPORT_OUTPUT_DIR)
    removed = 0
    for path in paths or []:
        if not path:
            continue
        real = os.path.realpath(path)
        if not real.startswith(base + os.sep):
            continue
        try:
            os.remove(real)
            removed += 1
        except FileNotFoundError:
            pass
        except OSError as e:
            logger.warning("Could not remove report file %s: %s", real, e)
    return removed


@clients_router.put("/{client_id}/assets", response_model=S.ClientOut)
async def set_assets(
    client_id: str,
    body: S.AssetsUpdate,
    bg: BackgroundTasks,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Replace full asset list for a client.

    Only security_admin can add/edit/remove assets.
    """
    client = await db.get(M.Client, client_id)
    if not client:
        raise HTTPException(404, "Client not found")

    for asset in list(client.assets):
        await db.delete(asset)

    new_assets = []
    for item in body.assets:
        asset_name = item.asset_name.strip()
        if not asset_name:
            continue

        asset = M.ClientAsset(
            client_id=client_id,
            asset_name=asset_name,
            cpe_string=item.cpe_string,
            excluded=item.excluded,
        )
        db.add(asset)
        new_assets.append(asset)

    await db.commit()
    await db.refresh(client)

    bg.add_task(_embed_assets_bg, new_assets)
    return client


async def _embed_assets_bg(assets: List[M.ClientAsset]):
    """Background: compute and store embeddings for new assets."""
    from services.matching.semantic_matcher import embed, normalize_product
    from core.database import AsyncSessionLocal

    if not assets:
        return

    texts = [normalize_product(asset.asset_name) for asset in assets]
    asset_ids = [asset.id for asset in assets]

    try:
        embeddings = embed(texts)

        async with AsyncSessionLocal() as db:
            for asset_id, embedding in zip(asset_ids, embeddings):
                asset = await db.get(M.ClientAsset, asset_id)
                if asset:
                    asset.embedding = embedding.tolist()
                    db.add(asset)

            await db.commit()

        logger.info("Background embedded %d assets", len(texts))

    except Exception as e:
        logger.error("Background asset embedding failed: %s", e, exc_info=True)


_HEADER_ASSET = {"asset", "assets", "asset name", "asset_name", "assetname", "name", "product",
                 "products", "product name", "product_name", "software", "hardware", "item"}
_HEADER_CPE = {"cpe", "cpe string", "cpe_string", "cpe23", "cpe 2.3"}


def _split_items(cell: str) -> list[str]:
    """Split 'A, B (x, y), C' on commas/semicolons that are outside brackets."""
    items, buf, depth = [], [], 0
    for ch in cell:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch in ",;\n" and depth == 0:
            items.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    items.append("".join(buf))
    return [" ".join(i.split()).strip(" \"'") for i in items if i.strip(" \"'\t\r\n")]


def parse_asset_csv(raw: bytes) -> list[dict]:
    """
    Parse an asset CSV in any of the common layouts:
      * a header row with an asset/name/product column (and optional cpe column);
      * one asset per line, optionally followed by a CPE;
      * assets as a comma-separated list on one line or in one cell
        (commas inside brackets, e.g. "ATM (Wincor, Diebold)", are kept);
      * a grid with several assets per row.
    Strips a UTF-8 BOM (Excel) and de-duplicates case-insensitively.
    """
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
    text = text.lstrip("\ufeff")
    if not text.strip():
        raise HTTPException(400, "Empty CSV file")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    table = [r for r in csv.reader(io.StringIO(text), dialect) if any(c.strip() for c in r)]
    if not table:
        raise HTTPException(400, "Empty CSV file")

    out: list[dict] = []
    head = [c.strip().lower() for c in table[0]]
    asset_idx = next((i for i, h in enumerate(head) if h in _HEADER_ASSET), None)
    if asset_idx is None:  # e.g. "Asset Name (required)"
        asset_idx = next((i for i, h in enumerate(head) if re.search(r"\basset", h) and len(h) <= 40), None)
    cpe_idx = next((i for i, h in enumerate(head) if h in _HEADER_CPE), None)

    if asset_idx is not None:
        for r in table[1:]:
            cell = r[asset_idx] if asset_idx < len(r) else ""
            cpe = (r[cpe_idx].strip() or None) if cpe_idx is not None and cpe_idx < len(r) else None
            names = _split_items(cell)
            for n in names:
                out.append({"asset_name": n, "cpe_string": cpe if len(names) == 1 else None})
    else:
        for r in table:
            cells = [c for c in r if c.strip()]
            if len(cells) == 2 and cells[1].strip().lower().startswith("cpe:"):
                out.append({"asset_name": " ".join(cells[0].split()), "cpe_string": cells[1].strip()})
                continue
            for c in cells:
                for n in _split_items(c):
                    if n.lower().startswith("cpe:"):
                        continue
                    out.append({"asset_name": n, "cpe_string": None})

    seen, rows = set(), []
    for row in out:
        name = row["asset_name"][:512]
        if name and name.lower() not in seen:
            seen.add(name.lower())
            rows.append({**row, "asset_name": name})
    return rows


@clients_router.post("/{client_id}/assets/import-csv", response_model=S.CsvImportResult)
async def import_assets_csv(
    client_id: str,
    bg: BackgroundTasks,
    file: UploadFile = File(...),
    mode: str = "merge",
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Import assets from a CSV file.
    mode=merge  — add new assets, keep existing ones (default).
    mode=replace — clear all assets then import.
    Expected columns: asset_name (required), cpe_string (optional).
    A header row is auto-detected; headerless files (one asset per line) are also accepted.
    """
    client = await db.get(M.Client, client_id)
    if not client:
        raise HTTPException(404, "Client not found")

    raw = await file.read()
    rows = parse_asset_csv(raw)

    if not rows:
        raise HTTPException(400, "No valid asset names found in CSV.")

    existing_names = {a.asset_name.strip().lower() for a in (client.assets or [])} if mode == "merge" else set()

    if mode == "replace":
        for asset in list(client.assets or []):
            await db.delete(asset)

    new_assets: list[M.ClientAsset] = []
    skipped = 0

    for row in rows:
        key = row["asset_name"].lower()
        if key in existing_names:          # already on the client, or repeated in the file
            skipped += 1
            continue
        existing_names.add(key)
        asset = M.ClientAsset(
            client_id=client_id,
            asset_name=row["asset_name"],
            cpe_string=row["cpe_string"],
            excluded=False,
        )
        db.add(asset)
        new_assets.append(asset)

    await db.commit()
    await db.refresh(client)
    bg.add_task(_embed_assets_bg, new_assets)

    logger.info(
        "[CSV Import] client=%s mode=%s imported=%d skipped=%d total=%d",
        client_id, mode, len(new_assets), skipped, len(rows),
    )

    return S.CsvImportResult(imported=len(new_assets), skipped=skipped, total=len(rows))


# ═══════════════════════════════════════════════════════════════════════════════
# CVEs
# ═══════════════════════════════════════════════════════════════════════════════

cves_router = APIRouter(prefix="/cves", tags=["CVEs"])


def _apply_cve_filters(q, severity, source, is_kev, search):
    if severity:
        q = q.where(M.CVE.severity == severity.upper())

    if source:
        q = q.where(M.CVE.source == source)

    if is_kev is not None:
        q = q.where(M.CVE.is_kev == is_kev)

    if search:
        like = f"%{search.strip()}%"
        q = q.where(
            or_(
                M.CVE.title.ilike(like),
                M.CVE.cve_ids.ilike(like),
                M.CVE.description.ilike(like),
                cast(M.CVE.affected_products, String).ilike(like),
                cast(M.CVE.cpe_strings, String).ilike(like),
            )
        )

    return q


@cves_router.get("", response_model=List[S.CVEOut])
async def list_cves(
    severity: Optional[str] = None,
    source: Optional[str] = None,
    is_kev: Optional[bool] = None,
    search: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    q = _apply_cve_filters(select(M.CVE), severity, source, is_kev, search)
    q = q.order_by(desc(M.CVE.priority_score), desc(M.CVE.date_added)).limit(limit).offset(offset)

    result = await db.execute(q)
    return result.scalars().all()


@cves_router.get("/count")
async def count_cves(
    severity: Optional[str] = None,
    source: Optional[str] = None,
    is_kev: Optional[bool] = None,
    search: Optional[str] = None,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    q = _apply_cve_filters(select(func.count(M.CVE.id)), severity, source, is_kev, search)
    total = await db.scalar(q)
    return {"total": total or 0}


@cves_router.post("", response_model=dict, status_code=201)
async def ingest_cve_manual(
    body: S.CVECreate,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Manually ingest a CVE.

    Normal path:
    - Create/update CVE.
    - Run matching engine.
    - Create alerts for matched clients.

    Direct path:
    - If direct_client_id is provided, bypass matching engine.
    - Create alert directly for selected client and asset.
    """
    norm = NormalizedCVE(
        cve_ids=body.cve_ids,
        title=body.title,
        vuln_type=body.vuln_type or "",
        severity=body.severity,
        cvss_score=body.cvss_score,
        affected_products=body.affected_products,
        cpe_strings=body.cpe_strings,
        description=body.description or "",
        impact=body.impact,
        attack_vector=body.attack_vector,
        remediation=body.remediation or "",
        refs=body.refs,
        vendor_advisory=body.vendor_advisory,
        source="manual",
    )

    new_count, _ = await upsert_cves([norm], db)

    result = await db.execute(select(M.CVE).where(M.CVE.cve_ids == body.cve_ids))
    cve = result.scalar_one_or_none()

    if not cve:
        raise HTTPException(500, "CVE creation failed")

    direct_client_id = getattr(body, "direct_client_id", None)
    direct_asset_name = getattr(body, "direct_asset_name", None)

    if direct_client_id:
        client = await db.get(M.Client, direct_client_id)
        if not client:
            raise HTTPException(404, "Selected client not found")

        existing_alert = await db.execute(
            select(M.Alert).where(
                M.Alert.cve_id == cve.id,
                M.Alert.client_id == client.id,
            )
        )
        existing = existing_alert.scalar_one_or_none()

        if existing:
            return {
                "cve_id": cve.id,
                "cve_ids": cve.cve_ids,
                "is_new_cve": new_count > 0,
                "alerts_created": 0,
                "matched_clients": [client.name],
                "message": f"Alert already exists for {client.name}",
            }

        asset_list = [direct_asset_name.strip()] if direct_asset_name else []

        alert = M.Alert(
            cve_id=cve.id,
            client_id=client.id,
            match_method="manual",
            match_score=1.0,
            matched_assets=asset_list,
            matched_cpes=[],
        )

        optional_values = {
            "raw_match_score": 1.0,
            "boosted_match_score": 1.0,
            "match_decision": "manual_confirmed",
            "match_reason": "Manually selected by analyst during CVE ingest.",
        }

        for field, value in optional_values.items():
            if hasattr(alert, field):
                setattr(alert, field, value)

        db.add(alert)
        await db.commit()

        logger.info(
            "[CVE Manual] Direct alert created: %s -> %s asset=%s",
            cve.cve_ids,
            client.name,
            direct_asset_name,
        )

        return {
            "cve_id": cve.id,
            "cve_ids": cve.cve_ids,
            "is_new_cve": new_count > 0,
            "alerts_created": 1,
            "matched_clients": [client.name],
            "message": "Manual client alert created successfully",
        }

    if not new_count:
        raise HTTPException(409, f"CVE {body.cve_ids} already exists")

    from services.matching.alert_factory import create_alerts_for_cve

    alerts_created, match_summaries = await create_alerts_for_cve(cve, db)

    return {
        "cve_id": cve.id,
        "cve_ids": cve.cve_ids,
        "is_new_cve": new_count > 0,
        "alerts_created": alerts_created,
        "matched_clients": [item["client_name"] for item in match_summaries],
    }


@cves_router.post("/{cve_id}/rematch", response_model=dict)
async def rematch_cve(
    cve_id: str,
    body: S.CVERematchRequest,
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Manually trigger CVE-to-asset matching for a CVE that already exists in the database.

    Direct mode (client_id provided):
    - Creates an alert for the specified client and optional asset list.
    - Skips silently if an alert already exists for that client.

    Full engine mode (no client_id):
    - Runs the semantic/CPE matching engine against all client assets.
    - Skips clients that already have an alert for this CVE.

    An audit record is written to cve_rematch_logs regardless of outcome.
    """
    cve = await db.get(M.CVE, cve_id)
    if not cve:
        raise HTTPException(404, "CVE not found")

    alerts_created = 0
    alerts_skipped = 0
    match_summaries: list = []
    per_client_results: list = []
    client_name = None
    match_mode = "full_engine"

    if body.client_ids or body.client_id:
        match_mode = "direct"
        # multi-list takes priority; single client_id becomes a list-of-one (backward-compat)
        ids_to_process = body.client_ids or ([body.client_id] if body.client_id else [])
        per_client_results: list = []
        asset_list = [a.strip() for a in (body.asset_names or []) if a.strip()]

        for cid in ids_to_process:
            try:
                client = await db.get(M.Client, cid)
                if not client:
                    per_client_results.append({
                        "client_id": cid, "client_name": None,
                        "result": "failed", "reason": "Client not found",
                    })
                    alerts_skipped += 1
                    continue

                existing = await db.execute(
                    select(M.Alert).where(
                        M.Alert.cve_id == cve.id,
                        M.Alert.client_id == client.id,
                    )
                )
                if existing.scalar_one_or_none():
                    per_client_results.append({
                        "client_id": cid, "client_name": client.name,
                        "result": "skipped", "reason": "Alert already exists",
                    })
                    alerts_skipped += 1
                    continue

                alert = M.Alert(
                    cve_id=cve.id,
                    client_id=client.id,
                    match_method="manual",
                    match_score=1.0,
                    matched_assets=asset_list,
                    matched_cpes=[],
                )
                for field, value in {
                    "raw_match_score": 1.0,
                    "boosted_match_score": 1.0,
                    "match_decision": "manual_confirmed",
                    "match_reason": "Manually triggered rematch by analyst.",
                }.items():
                    if hasattr(alert, field):
                        setattr(alert, field, value)

                db.add(alert)
                # flush per-row inside a savepoint so one IntegrityError doesn't abort the batch
                try:
                    async with db.begin_nested():
                        await db.flush()
                    alerts_created += 1
                    match_summaries.append({"client_name": client.name, "assets": asset_list})
                    per_client_results.append({
                        "client_id": cid, "client_name": client.name,
                        "result": "created", "reason": None,
                    })
                except Exception as flush_err:
                    per_client_results.append({
                        "client_id": cid, "client_name": client.name,
                        "result": "failed", "reason": str(flush_err),
                    })
                    alerts_skipped += 1

            except Exception as exc:
                per_client_results.append({
                    "client_id": cid, "client_name": cid,
                    "result": "failed", "reason": str(exc),
                })
                alerts_skipped += 1

        if alerts_created:
            await db.commit()

        # For single-client callers: preserve the original client_name on the log
        client_name = per_client_results[0]["client_name"] if len(ids_to_process) == 1 else None

        logger.info(
            "[CVE Rematch] direct: cve=%s clients=%d created=%d skipped=%d by %s",
            cve.cve_ids, len(ids_to_process), alerts_created, alerts_skipped, current_user.username,
        )
    else:
        from services.matching.alert_factory import create_alerts_for_cve

        alerts_created, match_summaries = await create_alerts_for_cve(cve, db)

        logger.info(
            "[CVE Rematch] full-engine: cve=%s created=%d by %s",
            cve.cve_ids, alerts_created, current_user.username,
        )

    matched_client_names = [
        item.get("client_name", str(item)) if isinstance(item, dict) else str(item)
        for item in match_summaries
    ]

    log = M.CVERematchLog(
        cve_id=cve.id,
        triggered_by=current_user.username,
        client_id=body.client_id if not body.client_ids else None,
        client_name=client_name,
        asset_names=body.asset_names,
        match_mode=match_mode,
        alerts_created=alerts_created,
        alerts_skipped=alerts_skipped,
        result_summary={
            "matched_clients": matched_client_names,
            "per_client_results": per_client_results if match_mode == "direct" else [],
        },
    )
    db.add(log)
    await db.commit()

    return {
        "cve_id": cve.id,
        "cve_ids": cve.cve_ids,
        "match_mode": match_mode,
        "alerts_created": alerts_created,
        "alerts_skipped": alerts_skipped,
        "matched_clients": matched_client_names,
        "per_client_results": per_client_results if match_mode == "direct" else [],
    }


@cves_router.get("/{cve_id}/rematch-logs", response_model=List[S.CVERematchLogOut])
async def get_rematch_logs(
    cve_id: str,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """Return the audit trail of manual rematch operations for a CVE."""
    cve = await db.get(M.CVE, cve_id)
    if not cve:
        raise HTTPException(404, "CVE not found")

    result = await db.execute(
        select(M.CVERematchLog)
        .where(M.CVERematchLog.cve_id == cve_id)
        .order_by(desc(M.CVERematchLog.triggered_at))
    )
    return result.scalars().all()


@cves_router.get("/{cve_id}", response_model=S.CVEOut)
async def get_cve(
    cve_id: str,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    cve = await db.get(M.CVE, cve_id)
    if not cve:
        raise HTTPException(404, "CVE not found")
    return cve


@cves_router.delete("/{cve_id}", status_code=204)
async def delete_cve(
    cve_id: str,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    cve = await db.get(M.CVE, cve_id)
    if not cve:
        raise HTTPException(404, "CVE not found")

    report_paths = (await db.execute(
        select(M.Report.pdf_path).where(M.Report.cve_id == cve_id)
    )).scalars().all()

    await db.delete(cve)
    await db.commit()
    _remove_report_files(report_paths)


@cves_router.post("/poll/{source}")
async def trigger_poll(
    source: str,
    _: M.User = Depends(require_reader),
):
    task_map = {
        "nvd": poll_nvd_task,
        "cisa": poll_cisa_task,
        "rss": poll_rss_task,
        "epss": poll_epss_task,
    }

    if source == "all":
        for task in [poll_nvd_task, poll_cisa_task, poll_rss_task]:
            task.delay()

        return {
            "status": "triggered",
            "sources": ["nvd", "cisa", "rss"],
        }

    if source not in task_map:
        raise HTTPException(400, f"Unknown source. Use: {list(task_map.keys()) + ['all']}")

    task_map[source].delay()
    return {"status": "triggered", "source": source}


# ═══════════════════════════════════════════════════════════════════════════════
# ALERTS
# ═══════════════════════════════════════════════════════════════════════════════

alerts_router = APIRouter(prefix="/alerts", tags=["Alerts"])


@alerts_router.get("/stats", response_model=dict)
async def alert_stats(
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    rows = await db.execute(
        select(M.Alert.status, func.count(M.Alert.id)).group_by(M.Alert.status)
    )

    stats = {row[0]: row[1] for row in rows}

    return {
        "pending": stats.get("pending", 0),
        "approved": stats.get("approved", 0),
        "rejected": stats.get("rejected", 0),
        "total": sum(stats.values()),
    }


@alerts_router.get("/grouped")
async def grouped_alerts(
    status: Optional[str] = None,
    search: Optional[str] = None,
    severity: Optional[str] = None,
    min_score: Optional[float] = Query(None, ge=0, le=1),
    kev_only: Optional[bool] = None,
    client_id: Optional[str] = None,
    match_method: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    sort_by: Optional[str] = Query(None),
    sort_dir: Optional[str] = Query("desc"),
    batch_id: Optional[str] = None,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Return alerts grouped by CVE.

    This keeps current DB design but gives analysts one CVE group with all
    affected customers/assets.
    """
    q = select(M.Alert).join(M.Alert.cve, isouter=True).join(M.Alert.client, isouter=True)

    if status:
        q = q.where(M.Alert.status == status)

    if severity:
        q = q.where(M.CVE.severity == severity.upper())

    if min_score is not None:
        q = q.where(M.Alert.match_score >= min_score)

    if kev_only is not None:
        q = q.where(M.CVE.is_kev == kev_only)

    if client_id:
        q = q.where(M.Alert.client_id == client_id)

    if match_method:
        q = q.where(M.Alert.match_method == match_method)

    if date_from:
        try:
            q = q.where(M.Alert.created_at >= datetime.fromisoformat(date_from))
        except ValueError:
            pass

    if date_to:
        try:
            q = q.where(M.Alert.created_at <= datetime.fromisoformat(date_to))
        except ValueError:
            pass

    if batch_id:
        q = q.where(M.Alert.batch_id == batch_id)

    if search:
        like = f"%{search.strip()}%"
        q = q.where(
            or_(
                M.CVE.cve_ids.ilike(like),
                M.CVE.title.ilike(like),
                M.Client.name.ilike(like),
                cast(M.Alert.matched_assets, String).ilike(like),
                cast(M.Alert.notes, String).ilike(like),
            )
        )

    q = q.order_by(desc(M.Alert.created_at))

    result = await db.execute(q)
    alerts = result.scalars().unique().all()

    groups = {}

    for alert in alerts:
        cve = alert.cve
        client = alert.client
        key = alert.cve_id

        if key not in groups:
            groups[key] = {
                "cve_id": key,
                "cve_ids": cve.cve_ids if cve else "Unknown",
                "title": cve.title if cve else "",
                "severity": cve.severity if cve else "UNKNOWN",
                "cvss_score": cve.cvss_score if cve else None,
                "priority_score": cve.priority_score if cve else None,
                "is_kev": cve.is_kev if cve else False,
                "counts": {
                    "pending": 0,
                    "approved": 0,
                    "rejected": 0,
                },
                "latest_alert_at": None,
                "alerts": [],
            }

        groups[key]["counts"][alert.status] = groups[key]["counts"].get(alert.status, 0) + 1

        if alert.created_at:
            cur = groups[key]["latest_alert_at"]
            if cur is None or alert.created_at > cur:
                groups[key]["latest_alert_at"] = alert.created_at

        groups[key]["alerts"].append(
            {
                "id": alert.id,
                "status": alert.status,
                "client_id": alert.client_id,
                "client_name": client.name if client else "Unknown",
                "client_email": client.email if client else "",
                "matched_assets": alert.matched_assets or [],
                "matched_cpes": alert.matched_cpes or [],
                "match_method": alert.match_method,
                "match_score": _safe_score(alert.match_score),
                "raw_match_score": _get_optional_attr(alert, "raw_match_score"),
                "boosted_match_score": _get_optional_attr(alert, "boosted_match_score"),
                "match_decision": _get_optional_attr(alert, "match_decision"),
                "match_reason": _get_optional_attr(alert, "match_reason"),
                "ai_verdict": _get_optional_attr(alert, "ai_verdict"),
                "ai_confidence": _get_optional_attr(alert, "ai_confidence"),
                "ai_reason": _get_optional_attr(alert, "ai_reason"),
                "ai_recommended_action": _get_optional_attr(alert, "ai_recommended_action"),
                "ai_verified_at": (
                    _get_optional_attr(alert, "ai_verified_at").isoformat()
                    if _get_optional_attr(alert, "ai_verified_at")
                    else None
                ),
                "ai_verified_by": _get_optional_attr(alert, "ai_verified_by"),
                "created_at": alert.created_at.isoformat() if alert.created_at else None,
                "reviewed_at": alert.reviewed_at.isoformat() if alert.reviewed_at else None,
                "reviewed_by": alert.reviewed_by,
                "notes": alert.notes,
            }
        )

    grouped = list(groups.values())

    _SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    _asc = (sort_dir or "desc").lower() == "asc"

    if sort_by == "severity":
        grouped.sort(key=lambda g: _SEV_ORDER.get(g["severity"], 0), reverse=not _asc)
    elif sort_by == "cvss":
        grouped.sort(key=lambda g: g.get("cvss_score") or 0, reverse=not _asc)
    elif sort_by == "date":
        grouped.sort(key=lambda g: g["latest_alert_at"] or datetime.min, reverse=not _asc)
    elif sort_by == "pending":
        grouped.sort(key=lambda g: g["counts"].get("pending", 0), reverse=not _asc)
    else:
        grouped.sort(
            key=lambda item: (
                item["counts"].get("pending", 0),
                item.get("priority_score") or 0,
            ),
            reverse=True,
        )

    return grouped


@alerts_router.get("", response_model=List[S.AlertOut])
async def list_alerts(
    status: Optional[str] = None,
    client_id: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    asset: Optional[str] = None,
    match_method: Optional[str] = None,
    min_score: Optional[float] = Query(None, ge=0, le=1),
    kev_only: Optional[bool] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    sort_by: Optional[str] = Query(None),
    sort_dir: Optional[str] = Query("desc"),
    batch_id: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Searchable alert queue.
    """
    q = select(M.Alert).join(M.Alert.cve, isouter=True).join(M.Alert.client, isouter=True)

    if status:
        q = q.where(M.Alert.status == status)

    if client_id:
        q = q.where(M.Alert.client_id == client_id)

    if severity:
        q = q.where(M.CVE.severity == severity.upper())

    if match_method:
        q = q.where(M.Alert.match_method == match_method)

    if min_score is not None:
        q = q.where(M.Alert.match_score >= min_score)

    if kev_only is not None:
        q = q.where(M.CVE.is_kev == kev_only)

    if search:
        like = f"%{search.strip()}%"
        q = q.where(
            or_(
                M.CVE.cve_ids.ilike(like),
                M.CVE.title.ilike(like),
                M.CVE.description.ilike(like),
                M.Client.name.ilike(like),
                M.Client.email.ilike(like),
                cast(M.Alert.matched_assets, String).ilike(like),
                cast(M.Alert.matched_cpes, String).ilike(like),
                cast(M.Alert.notes, String).ilike(like),
            )
        )

    if asset:
        like_asset = f"%{asset.strip()}%"
        q = q.where(cast(M.Alert.matched_assets, String).ilike(like_asset))

    if date_from:
        try:
            q = q.where(M.Alert.created_at >= datetime.fromisoformat(date_from))
        except ValueError:
            pass

    if date_to:
        try:
            q = q.where(M.Alert.created_at <= datetime.fromisoformat(date_to))
        except ValueError:
            pass

    if batch_id:
        q = q.where(M.Alert.batch_id == batch_id)

    _desc = (sort_dir or "desc").lower() != "asc"
    if sort_by == "severity":
        order_col = _SEV_RANK
    elif sort_by == "match_score":
        order_col = M.Alert.match_score
    elif sort_by == "client_name":
        order_col = M.Client.name
    else:
        order_col = M.Alert.created_at

    q = q.order_by(desc(order_col) if _desc else order_col).limit(limit).offset(offset)

    result = await db.execute(q)
    return result.scalars().unique().all()


@alerts_router.get("/batches")
async def list_alert_batches(
    limit: int = Query(30, ge=1, le=100),
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Return the most recent ingestion batches with alert counts.
    Used by the Alert Queue to surface Patch Tuesday bulk runs.
    """
    rows = await db.execute(
        select(
            M.Alert.batch_id,
            M.Alert.batch_label,
            func.count(M.Alert.id).label("total"),
            func.sum(
                case((M.Alert.status == "pending", 1), else_=0)
            ).label("pending_raw"),
            func.min(M.Alert.created_at).label("first_at"),
        )
        .where(M.Alert.batch_id.isnot(None))
        .group_by(M.Alert.batch_id, M.Alert.batch_label)
        .order_by(func.min(M.Alert.created_at).desc())
        .limit(limit)
    )
    batches = []
    for row in rows:
        batches.append({
            "batch_id": row.batch_id,
            "batch_label": row.batch_label,
            "total": row.total,
            "first_at": row.first_at.isoformat() if row.first_at else None,
        })
    return batches


@alerts_router.post("/bulk-reject-batch")
async def bulk_reject_batch(
    body: S.BulkRejectBatchRequest,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Reject all pending alerts in a batch, optionally filtered by max severity.

    max_severity: if set (e.g. "MEDIUM"), only reject alerts whose CVE severity
    is MEDIUM or lower. CRITICAL and HIGH are left for manual review.
    """
    _SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    max_rank = _SEV_ORDER.get((body.max_severity or "").upper(), 999)

    q = (
        select(M.Alert)
        .join(M.Alert.cve, isouter=True)
        .where(M.Alert.batch_id == body.batch_id, M.Alert.status == "pending")
    )
    result = await db.execute(q)
    alerts = result.scalars().unique().all()

    rejected_ids = []
    now = datetime.utcnow()
    for alert in alerts:
        cve = alert.cve
        sev = (cve.severity if cve else "UNKNOWN") or "UNKNOWN"
        if _SEV_ORDER.get(sev.upper(), 0) > max_rank:
            continue
        alert.status = "rejected"
        alert.reviewed_at = now
        alert.reviewed_by = current_user.username
        alert.declined_at = now
        alert.restored_at = None
        if body.notes:
            alert.notes = _append_note(alert.notes, body.notes)
        rejected_ids.append(alert.id)

    await db.commit()

    logger.info(
        "[Alerts] Bulk-reject-batch: batch=%s max_sev=%s rejected=%d by %s",
        body.batch_id, body.max_severity, len(rejected_ids), current_user.username,
    )

    return {
        "rejected": len(rejected_ids),
        "batch_id": body.batch_id,
        "message": f"{len(rejected_ids)} alerts rejected from batch",
    }


@alerts_router.post("/bulk-approve")
async def bulk_approve_alerts(
    body: S.BulkApproveRequest,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Approve multiple alerts and queue report generation for each.

    Enforces the same guardrails as single-approve:
      - match_score >= 95%
      - AI verdict must be MATCHED/APPROVED
    Alerts that fail a guardrail are skipped (not rejected); the rest proceed.
    """
    approved_ids = []
    skipped = []

    for alert_id in body.alert_ids:
        alert = await db.get(M.Alert, alert_id)

        if not alert or alert.status != "pending":
            continue

        score = _safe_score(alert.match_score)
        is_ai_asset_match = getattr(alert, "match_method", "") in _SCORE_GATE_EXEMPT
        if score < 0.95 and not is_ai_asset_match:
            skipped.append({"id": alert_id, "reason": f"Score {score * 100:.0f}% < 95%"})
            continue

        if not _verdict_passes(alert.ai_verdict):
            skipped.append({"id": alert_id, "reason": "AI verification not passed"})
            continue

        alert.status = "approved"
        alert.reviewed_at = datetime.utcnow()
        alert.reviewed_by = current_user.username

        if body.notes:
            alert.notes = _append_note(alert.notes, body.notes)

        approved_ids.append(alert_id)

    await db.commit()

    task_ids = []
    for alert_id in approved_ids:
        task = generate_report_task.delay(alert_id)
        task_ids.append(task.id)

    logger.info("[Alerts] Bulk approved %d / skipped %d by %s", len(approved_ids), len(skipped), current_user.username)

    return {
        "approved": len(approved_ids),
        "skipped": len(skipped),
        "skipped_details": skipped,
        "task_ids": task_ids,
        "message": f"{len(approved_ids)} approved, {len(skipped)} skipped (guardrails)",
    }


@alerts_router.post("/bulk-reject")
async def bulk_reject_alerts(
    body: S.BulkRejectRequest,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """Reject multiple pending alerts."""
    rejected_ids = []

    for alert_id in body.alert_ids:
        alert = await db.get(M.Alert, alert_id)

        if not alert or alert.status != "pending":
            continue

        alert.status = "rejected"
        alert.reviewed_at = datetime.utcnow()
        alert.reviewed_by = current_user.username
        alert.declined_at = datetime.utcnow()
        alert.restored_at = None

        if body.notes:
            alert.notes = _append_note(alert.notes, body.notes)

        rejected_ids.append(alert_id)

    await db.commit()

    logger.info("[Alerts] Bulk rejected %d alerts by %s", len(rejected_ids), current_user.username)

    return {
        "rejected": len(rejected_ids),
        "message": f"{len(rejected_ids)} alerts rejected",
    }


@alerts_router.post("/bulk-verify")
async def bulk_verify_alerts(
    body: S.BulkVerifyRequest,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Run AI verification concurrently on up to 10 pending alerts.
    Does NOT approve or reject — analyst still makes the final decision.
    """
    from services.matching.verifier import verify_cve_asset_match

    MAX_BATCH = 10
    alert_ids = body.alert_ids[:MAX_BATCH]

    eligible = []
    alert_objects = {}

    for alert_id in alert_ids:
        alert = await db.get(M.Alert, alert_id)
        if not alert or alert.status != "pending":
            continue
        score = _safe_score(alert.match_score)
        if score < 0.80 and alert.match_method != "manual":
            continue
        cve = alert.cve
        client = alert.client
        if not cve or not client:
            continue
        matched = alert.matched_assets or []
        eligible.append({
            "id": alert_id,
            "score": score,
            "match_method": alert.match_method or "",
            "cve_ids": cve.cve_ids,
            "title": cve.title or "",
            "description": cve.description or "",
            "affected_products": cve.affected_products or [],
            "cpe_strings": cve.cpe_strings or [],
            "vuln_type": cve.vuln_type or "",
            "asset_name": matched[0] if matched else "Unknown asset",
            "client_name": client.name,
        })
        alert_objects[alert_id] = alert

    if not eligible:
        return {"verified": 0, "results": [], "message": "No eligible pending alerts (score >= 80% required)"}

    sem = asyncio.Semaphore(5)

    async def _verify_one(d):
        async with sem:
            try:
                return await verify_cve_asset_match(
                    cve_id=d["cve_ids"],
                    title=d["title"],
                    description=d["description"],
                    affected_products=d["affected_products"],
                    cpe_strings=d["cpe_strings"],
                    vuln_type=d["vuln_type"],
                    asset_name=d["asset_name"],
                    client_name=d["client_name"],
                    match_method=d["match_method"],
                    match_score=d["score"],
                )
            except Exception as exc:
                return {"error": str(exc)}

    raw = await asyncio.gather(*[_verify_one(d) for d in eligible])

    verified_count = 0
    results_summary = []
    now = datetime.utcnow()

    for i, d in enumerate(eligible):
        result = raw[i]
        alert = alert_objects[d["id"]]
        # verify_cve_asset_match always returns an "error" key (None on success),
        # so test its value, not its presence.
        if result.get("error"):
            results_summary.append({"id": d["id"], "verdict": "ERROR", "reason": result.get("error")})
            continue
        verdict = result.get("verdict")
        confidence = result.get("confidence")
        reason = result.get("reason")
        recommended_action = result.get("recommended_action")
        for field, value in {
            "ai_verdict": verdict,
            "ai_confidence": confidence,
            "ai_reason": reason,
            "ai_recommended_action": recommended_action,
            "ai_verified_at": now,
            "ai_verified_by": current_user.username,
            "ai_model": settings.OPENAI_MODEL,
        }.items():
            if hasattr(alert, field):
                setattr(alert, field, value)
        alert.notes = _append_note(
            alert.notes,
            f"[AI Verification: {verdict}] Confidence: {round(float(confidence or 0) * 100)}%. "
            f"Reason: {reason}. Recommended Action: {recommended_action}",
        )
        verified_count += 1
        results_summary.append({"id": d["id"], "verdict": verdict, "confidence": confidence, "reason": reason})

    if verified_count:
        await db.commit()

    logger.info("[Alerts] Bulk verified %d alerts by %s", verified_count, current_user.username)

    return {
        "verified": verified_count,
        "results": results_summary,
        "message": f"{verified_count} of {len(eligible)} alerts verified",
    }


@alerts_router.get("/{alert_id}", response_model=S.AlertOut)
async def get_alert(
    alert_id: str,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    alert = await db.get(M.Alert, alert_id)

    if not alert:
        raise HTTPException(404, "Alert not found")

    return alert


@alerts_router.patch("/{alert_id}", response_model=dict)
async def action_alert(
    alert_id: str,
    body: S.AlertAction,
    bg: BackgroundTasks,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Approve, reject, or restore an alert.

    AI verdict never auto-approves or auto-rejects.
    The analyst still makes the final action here.
    """
    alert = await db.get(M.Alert, alert_id)

    if not alert:
        raise HTTPException(404, "Alert not found")

    previous_status = alert.status
    task_id = None

    if body.status == "approved":
        # Guardrails checked BEFORE any DB write — a failed approve leaves the alert unchanged.
        score = _safe_score(alert.match_score)
        is_ai_asset_match = alert.match_method in _SCORE_GATE_EXEMPT
        if score < 0.95 and not is_ai_asset_match:
            raise HTTPException(400, f"Cannot approve: match score is {score * 100:.0f}%. Reports require >= 95% match confidence. Use Override & Approve with a reason to approve anyway.")
        if not _verdict_passes(alert.ai_verdict):
            raise HTTPException(400, "Cannot approve: AI verification has not passed. Click 'AI Verify' first, or use Override & Approve with a reason.")

        # All guards passed — now write and queue.
        alert.status = "approved"
        alert.reviewed_at = datetime.utcnow()
        alert.reviewed_by = current_user.username
        if body.notes:
            alert.notes = _append_note(alert.notes, body.notes)
        await db.commit()

        task = generate_report_task.delay(alert_id)
        task_id = task.id
        logger.info(
            "[API] Report queued alert=%s task=%s score=%.2f verdict=%s",
            alert_id, task_id, _safe_score(alert.match_score), alert.ai_verdict,
        )

    else:
        # rejected / pending (restore) — no guardrails, commit immediately.
        alert.status = body.status
        alert.reviewed_at = datetime.utcnow()
        alert.reviewed_by = current_user.username
        if body.notes:
            alert.notes = _append_note(alert.notes, body.notes)
        if body.status == "rejected":
            alert.declined_at = datetime.utcnow()
            alert.restored_at = None
        elif body.status == "pending" and previous_status == "rejected":
            alert.restored_at = datetime.utcnow()
            alert.declined_at = None
        await db.commit()

    msg_map = {
        "approved": "Report generation started — check Reports in a few seconds",
        "rejected": "Alert moved to archive",
        "pending": "Alert restored to pending queue",
    }

    return {
        "alert_id": alert_id,
        "status": body.status,
        "report_task_id": task_id,
        "message": msg_map.get(body.status, "Done"),
    }


@alerts_router.post("/{alert_id}/override-approve", response_model=dict)
async def override_approve_alert(
    alert_id: str,
    body: S.AlertOverrideApprove,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Manually approve any pending alert, bypassing the AI-verdict and match-score
    gates. Requires a non-empty override_reason. Fully audited: overridden_by, overridden_at,
    override_reason are written to the alert row and a note is appended.
    """
    alert = await db.get(M.Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")

    if alert.status != "pending":
        raise HTTPException(
            400,
            f"Cannot override: alert is '{alert.status}' — only pending alerts can be overridden.",
        )

    # Manual override: an analyst can approve any pending alert with a written
    # reason, whatever the AI verdict or match score. Fully audited below.
    score = _safe_score(alert.match_score)
    now = datetime.utcnow()
    alert.status         = "approved"
    alert.reviewed_at    = now
    alert.reviewed_by    = current_user.username
    alert.overridden_by  = current_user.username
    alert.overridden_at  = now
    alert.override_reason = body.override_reason
    alert.notes = _append_note(
        alert.notes,
        f"[OVERRIDE] AI verification bypassed by {current_user.username}. "
        f"Original verdict: {alert.ai_verdict or 'none'}, match score {score * 100:.0f}%. "
        f"Reason: {body.override_reason}",
    )
    await db.commit()

    task = generate_report_task.delay(alert_id)
    logger.warning(
        "[OVERRIDE] alert=%s approved by=%s bypassing AI verdict='%s' score=%.2f reason=%r",
        alert_id, current_user.username, alert.ai_verdict or "blank", score, body.override_reason,
    )

    return {
        "alert_id":       alert_id,
        "status":         "approved",
        "report_task_id": task.id,
        "overridden_by":  current_user.username,
        "message":        "Override approved — report generation started.",
    }


@alerts_router.post("/{alert_id}/verify")
async def ai_verify_alert(
    alert_id: str,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Manual AI verification.

    This does NOT approve or reject automatically.
    It only stores AI verdict, confidence, reason, and recommendation.
    """
    alert = await db.get(M.Alert, alert_id)

    if not alert:
        raise HTTPException(404, "Alert not found")

    if alert.status != "pending":
        raise HTTPException(400, f"Only pending alerts can be verified. Current status: {alert.status}")

    score = _safe_score(alert.match_score)

    if score < 0.80 and alert.match_method not in ("manual", "ai_asset_match", "ai_screen"):
        raise HTTPException(
            400,
            f"AI verification requires match score >= 80%. Current score is {score * 100:.0f}%.",
        )

    cve = alert.cve
    client = alert.client

    if not cve or not client:
        raise HTTPException(400, "Alert is missing CVE or client details")

    matched_assets = alert.matched_assets or []
    asset_name = matched_assets[0] if matched_assets else "Unknown asset"

    from services.matching.verifier import verify_cve_asset_match

    result = await verify_cve_asset_match(
        cve_id=cve.cve_ids,
        title=cve.title or "",
        description=cve.description or "",
        affected_products=cve.affected_products or [],
        cpe_strings=cve.cpe_strings or [],
        vuln_type=cve.vuln_type or "",
        asset_name=asset_name,
        client_name=client.name,
        match_method=alert.match_method or "",
        match_score=score,
    )

    if result.get("error"):
        raise HTTPException(502, f"AI verification failed: {result.get('reason') or result.get('error')}")

    verdict = result.get("verdict")
    confidence = result.get("confidence")
    reason = result.get("reason")
    recommended_action = result.get("recommended_action")

    optional_values = {
        "ai_verdict": verdict,
        "ai_confidence": confidence,
        "ai_reason": reason,
        "ai_recommended_action": recommended_action,
        "ai_verified_at": datetime.utcnow(),
        "ai_verified_by": current_user.username,
        "ai_model": settings.OPENAI_MODEL,
    }

    for field, value in optional_values.items():
        if hasattr(alert, field):
            setattr(alert, field, value)

    ai_note = (
        f"[AI Verification: {verdict}] "
        f"Confidence: {round(float(confidence or 0) * 100)}%. "
        f"Reason: {reason}. "
        f"Recommended Action: {recommended_action}"
    )

    alert.notes = _append_note(alert.notes, ai_note)

    await db.commit()

    logger.info(
        "[AI Verify] alert=%s cve=%s client=%s asset=%s verdict=%s",
        alert.id,
        cve.cve_ids,
        client.name,
        asset_name,
        verdict,
    )

    return {
        "alert_id": alert.id,
        "status": alert.status,
        "asset_checked": asset_name,
        "verdict": verdict,
        "confidence": confidence,
        "reason": reason,
        "recommended_action": recommended_action,
        "message": "AI verification completed. Analyst must manually approve or reject the alert.",
    }


# ═══════════════════════════════════════════════════════════════════════════════
# REPORTS
# ═══════════════════════════════════════════════════════════════════════════════

reports_router = APIRouter(prefix="/reports", tags=["Reports"])


@reports_router.get("", response_model=List[S.ReportOut])
async def list_reports(
    status: Optional[str] = None,
    client_id: Optional[str] = None,
    search: Optional[str] = None,
    cve_ids: Optional[str] = None,
    asset: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    q = (
        select(M.Report)
        .join(M.Report.cve, isouter=True)
        .join(M.Report.client, isouter=True)
    )

    if asset:
        q = q.join(M.Alert, M.Report.alert_id == M.Alert.id, isouter=True)

    if status:
        q = q.where(M.Report.status == status)

    if client_id:
        q = q.where(M.Report.client_id == client_id)

    if cve_ids:
        q = q.where(M.CVE.cve_ids.ilike(f"%{cve_ids.strip()}%"))

    if asset:
        q = q.where(cast(M.Alert.matched_assets, String).ilike(f"%{asset.strip()}%"))

    if search:
        like = f"%{search.strip()}%"
        q = q.where(
            or_(
                M.Report.alert_number.ilike(like),
                M.CVE.cve_ids.ilike(like),
                M.CVE.title.ilike(like),
                M.Client.name.ilike(like),
            )
        )

    if date_from:
        try:
            q = q.where(M.Report.generated_at >= datetime.fromisoformat(date_from))
        except ValueError:
            pass

    if date_to:
        try:
            q = q.where(M.Report.generated_at <= datetime.fromisoformat(date_to + "T23:59:59"))
        except ValueError:
            pass

    q = q.order_by(desc(M.Report.generated_at))

    result = await db.execute(q)
    return result.scalars().unique().all()


@reports_router.get("/{report_id}", response_model=S.ReportOut)
async def get_report(
    report_id: str,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    report = await db.get(M.Report, report_id)

    if not report:
        raise HTTPException(404, "Report not found")

    return report


@reports_router.get("/{report_id}/pdf")
async def download_pdf(
    report_id: str,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Existing route name is /pdf, but current output is DOCX.
    Kept for frontend compatibility.
    """
    report = await db.get(M.Report, report_id)

    if not report or not report.pdf_path:
        raise HTTPException(404, "Report file not found")

    if not os.path.exists(report.pdf_path):
        raise HTTPException(404, "Report file missing from disk")

    filename = report.pdf_filename or f"{report.alert_number}.docx"

    if not filename.endswith(".docx"):
        filename = filename.replace(".pdf", ".docx").replace(".html", ".docx")

    return FileResponse(
        report.pdf_path,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        filename=filename,
    )


@reports_router.post("/{report_id}/send", response_model=dict)
async def send_report(
    report_id: str,
    current_user: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """
    Send report via SMTP.

    Note:
    This keeps your current behaviour but only marks as sent if SMTP succeeds.
    """
    report = await db.get(M.Report, report_id)

    if not report:
        raise HTTPException(404, "Report not found")

    if not settings.SMTP_USER or not settings.SMTP_CLIENT_ID or not settings.SMTP_CLIENT_SECRET:
        raise HTTPException(400, "Email (Graph API) is not configured")

    if not report.client or not report.client.email:
        raise HTTPException(400, "Client email missing")

    try:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, _send_report_email, report)

        report.status = "sent"
        report.sent_at = datetime.utcnow()
        await db.commit()

        logger.info(
            "[Email] Report %s sent to %s by %s",
            report.alert_number,
            report.client.email,
            current_user.username,
        )

        return {
            "ok": True,
            "sent_at": report.sent_at.isoformat(),
            "report_id": report_id,
            "email_sent": True,
            "email_error": None,
        }

    except Exception as e:
        logger.error("[Email] Failed to send report %s: %s", report_id, e, exc_info=True)
        raise HTTPException(500, f"Email send failed: {e}")


@reports_router.post("/{report_id}/regenerate", response_model=dict)
async def regenerate_report(
    report_id: str,
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    report = await db.get(M.Report, report_id)

    if not report:
        raise HTTPException(404, "Report not found")

    task = generate_report_task.delay(report.alert_id)

    return {
        "status": "queued",
        "report_id": report_id,
        "alert_id": report.alert_id,
        "task_id": task.id,
    }


_BROADCAST_TEST_EMAIL = "dinakaran@mitesp.com"

# Remediation string for the PHP advisory broadcast.
# The template splits on re.split(r'\.\s+', ...) to produce a numbered list,
# so each of the 4 phases ends with '. ' (period + space) as its boundary,
# and ALL internal sub-points use semicolons — never '. ' — so no mid-phase
# splits occur.  Version numbers (8.5.12 etc.) have '.' followed by a digit,
# never a space, so they are safe.  "e.g." is avoided for the same reason.
_PHP_REMEDIATION = (
    # Phase 1 — inventory
    "Inventory every PHP installation — locate all instances including vendor "
    "appliances and Windows software bundling php.exe or php-cgi.exe; hosting "
    "control panels (cPanel, Plesk); container images in registries (Artifact "
    "Registry, Docker Hub) using vulnerable base images; and CMS applications "
    "(WordPress, Drupal, Joomla, Magento); flag any system on PHP 8.1 or older "
    "as End-of-Life — those versions will not receive official patches. "
    # Phase 2 — patching
    "Patch the PHP runtime — upgrade to the fixed releases: PHP 8.5 to 8.5.12; "
    "PHP 8.4 to 8.4.27; PHP 8.3 to 8.3.36; PHP 8.2 to 8.2.35; for EOL versions "
    "(7.4, 8.0, 8.1) upgrade to PHP 8.2+ or apply LTS vendor backports "
    "(CloudLinux, TuxCare) or the minimal source backports published by the PHP "
    "security team for those branches; rebuild container images on managed "
    "services (GKE, Cloud Run, ECS) with patched PHP and redeploy; after "
    "updating, fully restart all PHP worker processes (systemctl restart php-fpm, "
    "systemctl restart apache2) — the patched code will not load into memory "
    "otherwise. "
    # Phase 3 — interim config mitigations
    "Apply interim mitigations in the effective php.ini (non-overridable at "
    "runtime): set session.upload_progress.enabled=0 (mitigates CVE-2026-109619) "
    "and memory_limit=-1 (mitigates CVE-2026-109618 out-of-memory corruption); "
    "restart the PHP service for these to take effect. "
    # Phase 4 — network / WAF containment
    "Network and WAF containment — deploy full-transaction detection (supported "
    "by WAFs such as Cloudflare) that inspects both the HTTP request and the "
    "origin response; enable WAF managed rulesets: Google Cloud Armor (File "
    "Upload and RFI categories in enforced mode); AWS WAF (block oversized "
    "request components and HTTP request bodies); Imunify360/LiteSpeed (update "
    "rulesets to 8.84 or 8.85); create WAF rules to block POST requests "
    "injecting PHPSESSID anomalously as a cookie key or "
    "PHP_SESSION_UPLOAD_PROGRESS into request body or headers; block "
    "multipart/form-data requests on paths where file uploads are not required; "
    "and move vulnerable EOL servers entirely off the public internet behind a "
    "strict VPN or zero-trust access proxy until upgraded."
)

_PHP_GENERIC_THREAT = (
    "Organisations running PHP in their environment should immediately apply "
    "the latest PHP security patches, restrict network access to vulnerable "
    "services, and monitor for signs of compromise."
)


@reports_router.post("/{report_id}/broadcast", response_model=dict)
async def broadcast_report(
    report_id: str,
    client_ids: List[str] = Form(default=[]),
    test: bool = Form(default=False),
    preview_for: Optional[str] = Form(default=None),
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Send an existing report's advisory through the full _build_email_html
    template to multiple clients.  Each client receives a separate Graph
    sendMail addressed only to their own TO + CC.  The stored report_data is
    deep-copied and patched in-memory; the original report row is never
    mutated.

    preview_for: client_id  — render HTML for that client, return without sending.
    test: true              — send only to dinakaran@mitesp.com (ignores client_ids).
    test: false             — send to every client in client_ids, one message each.
    """
    from sqlalchemy.orm import selectinload

    # ── Load source report ────────────────────────────────────────────────────
    q = await db.execute(
        select(M.Report)
        .options(selectinload(M.Report.client))
        .where(M.Report.id == report_id)
    )
    report = q.scalar_one_or_none()
    if not report:
        raise HTTPException(404, "Report not found")
    if not report.report_data:
        raise HTTPException(400, "Report has no stored report_data")

    if not preview_for and not (
        settings.SMTP_USER and settings.SMTP_CLIENT_ID and settings.SMTP_CLIENT_SECRET
    ):
        raise HTTPException(400, "Email (Graph API) is not configured on this server")

    # ── Build patched data copy — original row is never touched ──────────────
    data = copy.deepcopy(report.report_data)

    # Edit 1: both CVE IDs
    data["cve_ids"] = "CVE-2026-109618, CVE-2026-109619"

    # Edit 2: generic threat summary — no client name in any recipient's email
    data["client_note"]    = _PHP_GENERIC_THREAT
    data["threat_summary"] = _PHP_GENERIC_THREAT

    # Edit 3: detailed four-step remediation
    data["remediation"] = _PHP_REMEDIATION

    # Edit 4: fresh alert number shared across this broadcast campaign
    new_alert_number     = f"MITESP2610-{secrets.token_hex(3).upper()}"
    data["alert_number"] = new_alert_number
    data["generated_at"] = datetime.utcnow().isoformat()

    # Edit 5: detailed monitoring guidance as an inline HTML list
    _monitoring_items = [
        "Monitor PHP worker behaviour: alert on PHP worker processes "
        "(php-fpm) unexpectedly spawning shells (bash, sh, cmd), "
        "interpreters, or download tools (curl, wget).",
        "Scan for webshells: look for newly created .php files in web roots, "
        "unexpected cron jobs or scheduled tasks, and newly created local accounts.",
        "Review network egress: monitor outbound traffic for reverse-shell "
        "initialisation patterns (connections via /dev/tcp/, fsockopen, or mkfifo).",
        "Leverage threat intel platforms: if you use Google Security Operations, "
        "Wiz, or Huntress, ensure their curated detection rules for PHP2Shell "
        "are enabled and actively monitoring.",
    ]
    _lis = "".join(
        f'<li style="margin-bottom:6px;">{item}</li>'
        for item in _monitoring_items
    )
    data["monitoring_guidance"] = (
        f'<ul style="margin:0; padding-left:18px;">{_lis}</ul>'
    )

    # Edit 6: five references — template has 4 slots, so refs 4+5 share slot 4
    data["references"] = [
        "https://www.securityweek.com/php2shell-mass-exploitation-looms-for-leaked-critical-php-flaws/",
        "https://www.sophos.com/en-us/blog/proof-of-concept-exploit-released-for-php-vulnerabilities-109618-109619",
        "https://www.tenable.com/blog/php2shell-cve-2026-109618-cve-2026-109619-frequently-asked-questions-about-critical-php-remote",
        # refs 4 and 5 packed into the final template slot with a line break
        "https://cloud.google.com/blog/products/identity-security/responding-to-core-php-vulnerabilities-cve-2026-109618-cve-2026-109619"
        "<br>"
        "https://blog.cloudflare.com/php-vulnerabilities-waf-protection/",
    ]

    # Neutralise any residual source-client name in the data copy
    data["client_name"] = "All Clients"

    # Safety: strip any "[CONFIRM..." placeholder markers from every string field
    import re as _re
    _confirm_pat = _re.compile(r"\[CONFIRM[^\]]*\]", _re.IGNORECASE)

    def _strip_confirm(obj):
        if isinstance(obj, str):
            return _confirm_pat.sub("", obj).strip()
        if isinstance(obj, list):
            return [_strip_confirm(i) for i in obj]
        if isinstance(obj, dict):
            return {k: _strip_confirm(v) for k, v in obj.items()}
        return obj

    data = _strip_confirm(data)

    subject = (
        f"[CTI Advisory] {data.get('title', new_alert_number)} "
        f"— {data.get('severity', 'CRITICAL')}"
    )

    # ── Preview mode — render for one client, return HTML, send nothing ───────
    if preview_for:
        q2     = await db.execute(select(M.Client).where(M.Client.id == preview_for))
        pclient = q2.scalar_one_or_none()
        if not pclient:
            raise HTTPException(404, f"Preview client {preview_for!r} not found")
        html = _build_email_html(data, new_alert_number, pclient.name, trusted_html=True)
        return {
            "preview":      True,
            "alert_number": new_alert_number,
            "client_name":  pclient.name,
            "jmsl_in_html": "JMSL" in html,
            "cve_ids_in_html": "CVE-2026-109619" in html,
            "html":         html,
        }

    # ── Determine send targets ────────────────────────────────────────────────
    if test:
        targets = [{
            "client_id":   None,
            "client_name": f"Test ({_BROADCAST_TEST_EMAIL})",
            "to":          [_BROADCAST_TEST_EMAIL],
            "cc":          [],
        }]
    else:
        if not client_ids:
            raise HTTPException(400, "Select at least one client")
        result = await db.execute(
            select(M.Client).where(M.Client.id.in_(client_ids))
        )
        clients = list(result.scalars().all())
        if not clients:
            raise HTTPException(404, "No matching clients found for the given IDs")
        targets = []
        for c in clients:
            to_addrs = [a.strip() for a in c.email.split(",") if a.strip()]
            cc_addrs = [a.strip() for a in (c.email_cc or "").split(",") if a.strip()]
            targets.append({
                "client_id":   c.id,
                "client_name": c.name,
                "to":          to_addrs,
                "cc":          cc_addrs,
            })

    # ── Send per client — one Graph sendMail each, failure-isolated ───────────
    loop    = asyncio.get_event_loop()
    results = []

    for target in targets:
        client_html = _build_email_html(data, new_alert_number, target["client_name"], trusted_html=True)
        try:
            await loop.run_in_executor(
                None,
                _send_patch_tuesday_single,
                target["to"],
                target["cc"],
                subject,
                client_html,
                None,
                None,
            )
            success      = True
            error_detail = None
            logger.info(
                "[Broadcast] Sent %s → %s (%s) by %s",
                new_alert_number, target["client_name"],
                ", ".join(target["to"]), current_user.username,
            )
        except Exception as exc:
            success      = False
            error_detail = str(exc)
            logger.error("[Broadcast] Failed → %s: %s", target["client_name"], exc)

        log_entry = M.PatchTuesdaySend(
            subject         = subject,
            client_id       = target["client_id"],
            client_name     = target["client_name"],
            recipient_email = ", ".join(target["to"]),
            success         = success,
            error_detail    = error_detail,
            triggered_by    = current_user.username,
            is_test         = test,
        )
        db.add(log_entry)
        await db.commit()

        results.append({
            "client_id":   target["client_id"],
            "client_name": target["client_name"],
            "email":       ", ".join(target["to"]),
            "success":     success,
            "error":       error_detail,
        })

    return {
        "ok":           all(r["success"] for r in results),
        "test":         test,
        "alert_number": new_alert_number,
        "sent":         sum(1 for r in results if r["success"]),
        "failed":       sum(1 for r in results if not r["success"]),
        "results":      results,
    }


def _acquire_graph_token() -> str:
    """Acquire an OAuth2 access token for Microsoft Graph using client credentials."""
    import msal
    app = msal.ConfidentialClientApplication(
        settings.SMTP_CLIENT_ID,
        authority=f"https://login.microsoftonline.com/{settings.SMTP_TENANT_ID}",
        client_credential=settings.SMTP_CLIENT_SECRET,
    )
    result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
    if "access_token" not in result:
        raise RuntimeError(f"OAuth2 token error: {result.get('error_description', result)}")
    return result["access_token"]


def _graph_send_mail(
    access_token: str,
    to_recipients: list,
    cc_recipients: list,
    subject: str,
    html_body: str,
    attachments: Optional[list] = None,
) -> None:
    """
    Dispatch a single sendMail call to Microsoft Graph.

    attachments: list of Graph fileAttachment dicts, each with keys:
      @odata.type, name, contentType, contentBytes (base64 string)
    Omit or pass None for emails with no attachment (advisory sends).
    """
    import json
    import urllib.request
    import urllib.error

    message: dict = {
        "subject": subject,
        "body": {"contentType": "HTML", "content": html_body},
        "toRecipients": to_recipients,
        "ccRecipients": cc_recipients,
    }
    if attachments:
        message["attachments"] = attachments

    from core.mail_guard import guard_graph_message
    guard_graph_message(message)

    url = f"https://graph.microsoft.com/v1.0/users/{settings.SMTP_USER}/sendMail"
    req = urllib.request.Request(
        url,
        data=json.dumps({"message": message}).encode("utf-8"),
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Graph API error {e.code}: {e.read().decode()}")


def _send_report_email(report: M.Report) -> None:
    data        = report.report_data or {}
    client_name = report.client.name if report.client else "Client"
    subject     = f"[CTI Advisory] {data.get('title', report.alert_number)} — {data.get('severity', 'HIGH')}"
    html_body   = _build_email_html(data, report.alert_number, client_name)

    client_email = report.client.email if report.client else None
    if not client_email:
        raise RuntimeError("Client has no email address configured")

    to_recipients = [
        {"emailAddress": {"address": addr.strip()}}
        for addr in client_email.split(",")
        if addr.strip()
    ]
    cc_recipients = [
        {"emailAddress": {"address": addr.strip()}}
        for addr in (getattr(report.client, "email_cc", "") or "").split(",")
        if addr.strip()
    ]

    token = _acquire_graph_token()
    _graph_send_mail(token, to_recipients, cc_recipients, subject, html_body)
    logger.info("[Email] Report %s sent to %s", report.alert_number, client_email)

def _build_email_html(data: dict, alert_number: str, client_name: str, trusted_html: bool = False) -> str:
    import base64, pathlib as _pl, re
    from datetime import datetime

    # Logo
    logo_path = _pl.Path(__file__).parent.parent / "static" / "MIT_LOGO.png"
    if logo_path.exists():
        b64 = base64.b64encode(logo_path.read_bytes()).decode()
        logo_src = f"data:image/png;base64,{b64}"
    else:
        logo_src = ""

    # Template
    tpl_path = _pl.Path(__file__).parent.parent / "templates" / "email_report.html"
    template = tpl_path.read_text(encoding="utf-8")

    def g(key, default="—"):
        v = data.get(key, "")
        if isinstance(v, list):
            return ", ".join(str(i) for i in v if i) if v else default
        return str(v).strip() if v else default

    def _trim_summary(text, limit=300):
        """Trim a summary to ~limit chars at a sentence/word boundary (no mid-word cut)."""
        text = (text or "").strip()
        if len(text) <= limit:
            return text
        cut = text[:limit]
        # Prefer ending at the last sentence terminator
        for sep in (". ", "! ", "? "):
            idx = cut.rfind(sep)
            if idx > limit * 0.5:
                return cut[:idx + 1].strip()
        # Otherwise cut at the last space and add ellipsis
        sp = cut.rfind(" ")
        return (cut[:sp] if sp > 0 else cut).strip() + "…"

    def list_slot(key, count, alt_key=None):
        items = data.get(key) or (data.get(alt_key) if alt_key else None) or []
        if isinstance(items, str):
            items = [s.strip() for s in items.split("\n") if s.strip()]
        return {i + 1: items[i] if i < len(items) else "" for i in range(count)}

    severity  = g("severity", "HIGH")
    impacts   = list_slot("impact", 5, "impacts")

    def make_ul(items):
        filtered = [i for i in items.values() if i]
        if not filtered:
            return "—"
        lis = "".join(f'<li style="margin-bottom:6px;">{escape(str(item))}</li>' for item in filtered)
        return f'<ul style="margin:0; padding-left:18px;">{lis}</ul>'

    def make_ol(items):
        filtered = [i for i in items.values() if i]
        if not filtered:
            return "—"
        lis = "".join(f'<li style="margin-bottom:7px;">{escape(str(item))}</li>' for item in filtered)
        return f'<ol style="margin:0; padding-left:18px;">{lis}</ol>'

    # remediation is a single string — split into sentences
    remed_raw = data.get("remediation", "")
    if remed_raw:
        remed_items = [s.strip().rstrip(".") + "." for s in re.split(r"\.\s+", remed_raw) if s.strip()]
    else:
        remed_items = []
    remeds = {i + 1: remed_items[i] if i < len(remed_items) else "" for i in range(5)}

    refs      = list_slot("references", 4)

    replacements = {
        "{{LOGO_SRC}}":                logo_src,
        "{{ALERT_TITLE}}":             g("title", alert_number),
        "{{SEVERITY}}":                severity,
        "{{ALERT_NUMBER}}":            alert_number,
        "{{CVE_ID}}":                  g("cve_ids", g("cve_id", "—")),
        "{{TYPE}}":                    g("type", g("vulnerability_type", "Vulnerability")),
        "{{TARGET_PLATFORMS}}":        g("target_platforms", g("affected_products", "—")),
        "{{CLIENT_NAME}}":             client_name,
        "{{GENERATED_DATE}}":          data.get("generated_at", "")[:10] if data.get("generated_at") else datetime.now().strftime("%B %d, %Y"),
        "{{AFFECTED_PRODUCT}}":        g("affected_products", g("product", "—")),
        "{{THREAT_SUMMARY}}":          _trim_summary(g("threat_summary", g("client_note", g("executive_summary", "—")))),
        "{{DESCRIPTION_PARAGRAPH_1}}": g("description", g("executive_summary", "—")),
        "{{DESCRIPTION_PARAGRAPH_2}}": g("technical_details", ""),
        "{{DESCRIPTION_PARAGRAPH_3}}": g("description_3", ""),
        "{{AFFECTED_PRODUCTS_LIST}}":  g("affected_products", "—"),
        "{{AFFECTED_VERSIONS}}":       g("affected_versions", g("versions", "—")),
        "{{SEVERITY_DETAILS}}":        g("severity_detail", f"CVSS {g('cvss_score', '—')} — {severity}"),
        
        
        
        
        
        "{{IMPACT_LIST}}":             make_ul(impacts),
        "{{REMEDIATION_LIST}}":        make_ol(remeds),
        "{{EPSS_SCORE}}":              g("epss_note", g("epss_score", "Not available")),
        "{{ATTACK_VECTOR}}":           g("attack_vector", "—"),
        
        
        
        
        
        "{{MONITORING_GUIDANCE}}":     g("monitoring_guidance", g("detection",
                                         "Monitor for indicators of compromise (IoCs) "
                                         "associated with this vulnerability and apply "
                                         "vendor patches promptly.")),
        "{{REFERENCE_1}}":             refs[1],
        "{{REFERENCE_2}}":             refs[2],
        "{{REFERENCE_3}}":             refs[3],
        "{{REFERENCE_4}}":             refs[4],
        "{{DISCLAIMER_TEXT}}":         g("disclaimer", "This information is provided on an \"as-is\" basis without any warranties of any kind. Products that are beyond their End of General Support period are excluded from evaluation."),
        "{{ORGANIZATION_NAME}}":       "Millennium IT ESP",
    }

    # Report fields come from LLM output and CVE feed text: escape them so
    # feed-supplied markup can't inject HTML/links into client emails.
    # trusted_html=True is only for analyst-authored content (the broadcast
    # endpoint builds its own HTML lists/links); never for LLM/feed data.
    raw_html = {"{{LOGO_SRC}}", "{{IMPACT_LIST}}", "{{REMEDIATION_LIST}}"}
    if trusted_html:
        raw_html |= {"{{MONITORING_GUIDANCE}}", "{{REFERENCE_1}}", "{{REFERENCE_2}}",
                     "{{REFERENCE_3}}", "{{REFERENCE_4}}"}
    for placeholder, value in replacements.items():
        value = value if value else ""
        if placeholder not in raw_html:
            value = escape(str(value))
        template = template.replace(placeholder, value)

    return template

samples_router = APIRouter(prefix="/sample-reports", tags=["Sample Reports"])


@samples_router.get("")
async def get_sample_reports(
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    # This handler existed without a route decorator, so the Sample Reports
    # page's list call returned 405 and the page always showed empty.
    result = await db.execute(select(M.SampleReport).order_by(desc(M.SampleReport.uploaded_at)))
    reports = result.scalars().all()

    return [
        {
            "doc_id": report.id,
            "filename": report.filename,
            "severity": report.severity,
            "vuln_type": report.vuln_type,
            "uploaded_at": report.uploaded_at.isoformat() if report.uploaded_at else None,
        }
        for report in reports
    ]


@samples_router.post("/upload")
async def upload_sample_report(
    file: UploadFile = File(...),
    severity: Optional[str] = None,
    vuln_type: Optional[str] = None,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Upload sample report used as RAG/style reference.
    Supports PDF, TXT, and Markdown.
    """
    filename = file.filename or "sample_report"
    ext = os.path.splitext(filename.lower())[1]

    content = await file.read()

    text = ""

    try:
        if ext == ".pdf":
            text = _extract_pdf_text(content)

        elif ext in (".txt", ".md", ".markdown"):
            text = content.decode("utf-8", errors="ignore")

        else:
            raise HTTPException(400, "Unsupported file type. Use PDF, TXT, or Markdown.")

    except HTTPException:
        raise

    except Exception as e:
        logger.error("Sample report extraction failed: %s", e, exc_info=True)
        raise HTTPException(400, f"Could not extract text from uploaded file: {e}")

    text = (text or "").strip()

    if not text:
        raise HTTPException(400, "No extractable text found in file")

    doc_id = await add_sample_report(
        text=text,
        filename=filename,
        severity=severity,
        vuln_type=vuln_type,
    )

    sample = M.SampleReport(
        filename=filename,
        severity=severity.upper() if severity else None,
        vuln_type=vuln_type,
        full_text=text,
        chroma_doc_id=doc_id,
    )

    db.add(sample)
    await db.commit()
    await db.refresh(sample)

    return {
        "ok": True,
        "doc_id": sample.id,
        "filename": filename,
        "severity": sample.severity,
        "vuln_type": sample.vuln_type,
        "chars": len(text),
    }


@samples_router.delete("/{doc_id}", status_code=204)
async def delete_sample_report_route(
    doc_id: str,
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    sample = await db.get(M.SampleReport, doc_id)

    if not sample:
        raise HTTPException(404, "Sample report not found")

    await db.delete(sample)
    await db.commit()



# ─── Notification Recipients ────────────────────────────────────────────────
notifications_router = APIRouter(prefix="/notifications", tags=["Notifications"])


@notifications_router.get("/recipients")
async def list_recipients(
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    from sqlalchemy import select as _sel
    r = await db.execute(_sel(M.NotificationRecipient).order_by(M.NotificationRecipient.created_at.desc()))
    items = r.scalars().all()
    return [
        {
            "id": str(x.id), "email": x.email, "name": x.name,
            "notify_openai": x.notify_openai, "notify_feeds": x.notify_feeds,
            "notify_pipeline": x.notify_pipeline, "notify_email_send": x.notify_email_send,
            "enabled": x.enabled, "created_at": x.created_at.isoformat(),
        }
        for x in items
    ]


@notifications_router.post("/recipients", status_code=201)
async def add_recipient(
    body: S.NotificationRecipientCreate,
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    rec = M.NotificationRecipient(
        email=body.email.strip().lower(),
        name=body.name,
        notify_openai=body.notify_openai,
        notify_feeds=body.notify_feeds,
        notify_pipeline=body.notify_pipeline,
        notify_email_send=body.notify_email_send,
        enabled=body.enabled,
    )
    db.add(rec)
    try:
        await db.commit()
    except Exception as e:
        await db.rollback()
        raise HTTPException(400, f"Could not add recipient: {e}")
    return {"id": str(rec.id), "email": rec.email}


@notifications_router.put("/recipients/{recipient_id}")
async def update_recipient(
    recipient_id: str,
    body: S.NotificationRecipientUpdate,
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    rec = await db.get(M.NotificationRecipient, recipient_id)
    if not rec:
        raise HTTPException(404, "Recipient not found")
    for field in ("name", "notify_openai", "notify_feeds", "notify_pipeline", "notify_email_send", "enabled"):
        val = getattr(body, field, None)
        if val is not None:
            setattr(rec, field, val)
    await db.commit()
    return {"id": str(rec.id), "updated": True}


@notifications_router.delete("/recipients/{recipient_id}", status_code=204)
async def delete_recipient(
    recipient_id: str,
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    rec = await db.get(M.NotificationRecipient, recipient_id)
    if not rec:
        raise HTTPException(404, "Recipient not found")
    await db.delete(rec)
    await db.commit()
    return None


@notifications_router.post("/test")
async def send_test_notification(
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """Send a test alert to all opted-in recipients across all categories."""
    from services.notifications import send_admin_alert
    sent_any = False
    for cat in ("openai", "feeds", "pipeline", "email_send"):
        result = await send_admin_alert(
            db, cat,
            f"Test Notification — {cat}",
            f"This is a test alert for the {cat} category, triggered manually by {current_user.username}. "
            f"If you received this, your notification settings are working correctly."
        )
        sent_any = sent_any or result
    return {"sent": sent_any, "triggered_by": current_user.username}


def _extract_pdf_text(content: bytes) -> str:
    import io

    text_parts = []

    try:
        import pdfplumber

        with pdfplumber.open(io.BytesIO(content)) as pdf:
            for page in pdf.pages:
                extracted = page.extract_text() or ""
                if extracted:
                    text_parts.append(extracted)

        text = "\n".join(text_parts).strip()

        if text:
            return text

    except Exception as e:
        logger.warning("pdfplumber extraction failed: %s", e)

    try:
        from PyPDF2 import PdfReader

        reader = PdfReader(io.BytesIO(content))

        for page in reader.pages:
            extracted = page.extract_text() or ""
            if extracted:
                text_parts.append(extracted)

        return "\n".join(text_parts).strip()

    except Exception as e:
        raise RuntimeError(f"PDF extraction failed: {e}")


# ═══════════════════════════════════════════════════════════════════════════════
# SYSTEM
# ═══════════════════════════════════════════════════════════════════════════════

system_router = APIRouter(prefix="/system", tags=["System"])


@system_router.get("/health", response_model=S.HealthOut)
async def health_check(
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    db_ok = False
    redis_ok = False
    model_ok = False

    try:
        await db.execute(select(func.count(M.CVE.id)))
        db_ok = True
    except Exception as e:
        logger.warning("DB health check failed: %s", e)

    try:
        redis_client = redis.from_url(settings.REDIS_URL)
        redis_ok = bool(redis_client.ping())
    except Exception as e:
        logger.warning("Redis health check failed: %s", e)

    try:
        from services.matching.semantic_matcher import get_model

        model = get_model()
        model_ok = model is not None
    except Exception as e:
        logger.warning("Embedding model health check failed: %s", e)

    status = "ok" if db_ok and redis_ok else "degraded"

    return S.HealthOut(
        status=status,
        db=db_ok,
        redis=redis_ok,
        embedding_model_loaded=model_ok,
    )


@system_router.get("/stats", response_model=S.DashboardStats)
async def system_stats(
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    clients = await db.scalar(select(func.count(M.Client.id))) or 0
    cves = await db.scalar(select(func.count(M.CVE.id))) or 0
    alerts_total = await db.scalar(select(func.count(M.Alert.id))) or 0
    alerts_pending = await db.scalar(
        select(func.count(M.Alert.id)).where(M.Alert.status == "pending")
    ) or 0
    reports_draft = await db.scalar(
        select(func.count(M.Report.id)).where(M.Report.status == "draft")
    ) or 0
    reports_sent = await db.scalar(
        select(func.count(M.Report.id)).where(M.Report.status == "sent")
    ) or 0
    critical_cves = await db.scalar(
        select(func.count(M.CVE.id)).where(M.CVE.severity == "CRITICAL")
    ) or 0
    kev_cves = await db.scalar(
        select(func.count(M.CVE.id)).where(M.CVE.is_kev == True)  # noqa: E712
    ) or 0

    last_poll_nvd = await _last_poll_time(db, "nvd")
    last_poll_cisa = await _last_poll_time(db, "cisa_kev")
    last_poll_rss = await _last_poll_time(db, "rss")

    return S.DashboardStats(
        clients=clients,
        cves=cves,
        alerts_pending=alerts_pending,
        alerts_total=alerts_total,
        reports_draft=reports_draft,
        reports_sent=reports_sent,
        critical_cves=critical_cves,
        kev_cves=kev_cves,
        last_poll_nvd=last_poll_nvd,
        last_poll_cisa=last_poll_cisa,
        last_poll_rss=last_poll_rss,
    )


@system_router.post("/embed-assets")
async def trigger_asset_embedding(
    _: M.User = Depends(require_admin),
):
    task = embed_assets_task.delay()

    return {
        "status": "queued",
        "task_id": task.id,
        "message": "Asset embedding task queued",
    }


@system_router.post("/backfill-affected-products")
async def backfill_affected_products(
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Re-extract affected_products from stored raw_data for NVD CVEs that were
    ingested before the 'affected.affectedData' extraction was implemented.
    Safe to run multiple times — only processes CVEs with empty affected_products.
    """
    from services.ingestion.nvd_poller import _get_affected_data

    result = await db.execute(
        select(M.CVE.id)
        .where(M.CVE.source == "nvd")
        .where(M.CVE.raw_data.isnot(None))
        .where(
            or_(
                M.CVE.affected_products.is_(None),
                cast(M.CVE.affected_products, String).in_(["null", "[]", ""]),
            )
        )
    )
    ids_to_process = [row[0] for row in result.fetchall()]

    updated = 0
    skipped = 0
    BATCH = 100

    for i in range(0, len(ids_to_process), BATCH):
        batch_ids = ids_to_process[i : i + BATCH]
        batch_result = await db.execute(select(M.CVE).where(M.CVE.id.in_(batch_ids)))
        cves = batch_result.scalars().all()

        for cve in cves:
            if not cve.raw_data:
                skipped += 1
                continue
            products = _get_affected_data(cve.raw_data)
            if not products:
                skipped += 1
                continue
            cve.affected_products = products
            updated += 1

        await db.commit()

    logger.info("[Backfill] affected_products: updated=%d skipped=%d total=%d", updated, skipped, len(ids_to_process))
    return {"updated": updated, "skipped": skipped, "total": len(ids_to_process)}


@system_router.get("/ai-screen/status")
async def ai_screen_status(
    _: M.User = Depends(require_reader),
    db: AsyncSession = Depends(get_db),
):
    """Scheduled AI screening: settings, queue size and the last runs."""
    from datetime import timedelta

    since = datetime.utcnow() - timedelta(days=settings.AI_SCREEN_LOOKBACK_DAYS)
    pending = await db.scalar(
        select(func.count(M.CVE.id)).where(
            M.CVE.ai_screened_at.is_(None),
            M.CVE.ai_screen_attempts < settings.AI_SCREEN_MAX_ATTEMPTS,
            M.CVE.date_added >= since,
        )
    ) or 0
    runs = (await db.execute(
        select(M.PollLog).where(M.PollLog.source == "ai_screen").order_by(desc(M.PollLog.run_at)).limit(10)
    )).scalars().all()
    return {
        "enabled": settings.AI_SCREEN_ENABLED,
        "provider": settings.AI_SCREEN_PROVIDER,
        "model": settings.AI_SCREEN_MODEL if settings.AI_SCREEN_PROVIDER.lower() != "azure"
                 else (settings.AI_SCREEN_AZURE_DEPLOYMENT or settings.AZURE_OPENAI_DEPLOYMENT),
        "interval_hours": settings.AI_SCREEN_INTERVAL_HOURS,
        "lookback_days": settings.AI_SCREEN_LOOKBACK_DAYS,
        "pending_cves": pending,
        "runs": [
            {
                "run_at": r.run_at.isoformat() + "Z" if r.run_at else None,
                "cves_screened": r.new_cves, "alerts_created": r.new_alerts,
                "duration_seconds": r.duration_seconds, "error": r.error,
            }
            for r in runs
        ],
    }


@system_router.post("/ai-screen/run")
async def ai_screen_run_now(_: M.User = Depends(require_admin)):
    """Queue a screening run now (same job the 3-hourly schedule runs)."""
    task = ai_screen_cves_task.delay(force=True)
    return {"status": "queued", "task_id": task.id}


async def _last_poll_time(db: AsyncSession, source: str):
    result = await db.execute(
        select(M.PollLog)
        .where(M.PollLog.source == source)
        .order_by(desc(M.PollLog.run_at))
        .limit(1)
    )

    row = result.scalar_one_or_none()

    if row:
        return row.run_at

    return None


# ═══════════════════════════════════════════════════════════════════════════════
# PATCH TUESDAY
# ═══════════════════════════════════════════════════════════════════════════════

# Graph API hard limit for inline base64 attachments via the simple sendMail path.
# Above this size the request is rejected by the API. The upload-session path
# would handle larger files but is significantly more complex; reject early
# with a clear message so the user can reduce the file size.
_PT_PDF_MAX_BYTES = 3 * 1024 * 1024  # 3 MB

# Fixed test recipient — never send to real clients during development.
_PT_TEST_EMAIL = "dinakaran@mitesp.com"


def _build_patch_tuesday_html(subject: str, body_text: str) -> str:
    """
    Branded HTML for Patch Tuesday bulletins.
    Reuses the same logo embed, colour palette, and footer as advisory emails.
    """
    import base64
    import pathlib as _pl
    from datetime import datetime

    logo_path = _pl.Path(__file__).parent.parent / "static" / "MIT_LOGO.png"
    if logo_path.exists():
        b64 = base64.b64encode(logo_path.read_bytes()).decode()
        logo_src = f"data:image/png;base64,{b64}"
    else:
        logo_src = ""

    from html import escape as _esc
    date_str   = datetime.now().strftime("%B %d, %Y")
    body_html  = "<br>".join(_esc(line) for line in body_text.splitlines())
    subject    = _esc(subject)
    logo_tag   = (
        f'<img src="{logo_src}" alt="Millennium IT ESP" height="40" style="display:block;">'
        if logo_src else ""
    )

    return f"""\
<!DOCTYPE html><html><body style="margin:0;padding:0;background:#f4f6f8;font-family:Arial,sans-serif;">
<table width="100%" cellspacing="0" cellpadding="0" style="background:#f4f6f8;padding:24px 0;">
<tr><td align="center">
  <table width="640" cellspacing="0" cellpadding="0"
    style="background:#fff;border:1px solid #d9dee5;border-top:6px solid #d71920;">
    <tr><td style="padding:20px 30px;border-bottom:1px solid #e5e7eb;">
      <table width="100%" cellspacing="0" cellpadding="0"><tr>
        <td>{logo_tag}</td>
        <td align="right" style="font-family:Arial,sans-serif;font-size:11px;color:#6b7280;">
          Security Advisory<br>{date_str}
        </td>
      </tr></table>
    </td></tr>
    <tr><td style="padding:24px 30px 10px;">
      <div style="font-size:11px;color:#6b7280;text-transform:uppercase;letter-spacing:1px;font-weight:bold;margin-bottom:6px;">
        Patch Tuesday Bulletin — Millennium IT ESP CTI
      </div>
      <h1 style="margin:0;font-size:22px;color:#111827;font-family:Arial,sans-serif;">{subject}</h1>
    </td></tr>
    <tr><td style="padding:14px 30px 30px;font-size:14px;line-height:22px;color:#374151;font-family:Arial,sans-serif;">
      <p style="margin:0;">{body_html}</p>
    </td></tr>
    <tr><td style="padding:16px 30px;background:#111827;color:#e5e7eb;font-size:12px;font-family:Arial,sans-serif;">
      This bulletin is issued by the Millennium IT ESP Cyber Threat Intelligence team.<br>
      For queries, contact your designated security analyst.
    </td></tr>
  </table>
</td></tr></table>
</body></html>"""


def _send_patch_tuesday_single(
    to_addresses: list,
    cc_addresses: list,
    subject: str,
    html_body: str,
    pdf_bytes: Optional[bytes],
    pdf_filename: Optional[str],
) -> None:
    """
    Sync helper (runs in executor). Acquires a fresh token and dispatches one
    Graph sendMail for a single recipient set.  Called once per client so a
    failure for one client does not block the others.
    """
    import base64

    token = _acquire_graph_token()

    to_r = [{"emailAddress": {"address": a}} for a in to_addresses]
    cc_r = [{"emailAddress": {"address": a}} for a in cc_addresses]

    attachments = None
    if pdf_bytes and pdf_filename:
        attachments = [{
            "@odata.type": "#microsoft.graph.fileAttachment",
            "name": pdf_filename,
            "contentType": "application/pdf",
            "contentBytes": base64.b64encode(pdf_bytes).decode(),
        }]

    _graph_send_mail(token, to_r, cc_r, subject, html_body, attachments)


patch_tuesday_router = APIRouter(prefix="/patch-tuesday", tags=["Patch Tuesday"])


@patch_tuesday_router.post("/send", response_model=dict)
async def patch_tuesday_send(
    subject: str = Form(...),
    body: str = Form(...),
    client_ids: List[str] = Form(default=[]),
    test: bool = Form(default=False),
    pdf: Optional[UploadFile] = File(default=None),
    current_user: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """
    Manual Patch Tuesday bulk send.

    Accepts: subject, body (plain text), list of client IDs, optional PDF
    attachment (≤ 3 MB), and a test flag.

    When test=true  → sends only to dinakaran@mitesp.com regardless of client_ids.
    When test=false → sends to each selected client's TO + CC addresses.

    One client failing does NOT abort the rest.  A per-client result array is
    always returned so the caller knows exactly who received the email.
    """
    # ── Validate body ─────────────────────────────────────────────────────────
    if not body.strip():
        raise HTTPException(400, "Message body cannot be empty")

    if not subject.strip():
        raise HTTPException(400, "Subject cannot be empty")

    # ── Validate Graph config ─────────────────────────────────────────────────
    if not (settings.SMTP_USER and settings.SMTP_CLIENT_ID and settings.SMTP_CLIENT_SECRET):
        raise HTTPException(400, "Email (Graph API) is not configured on this server")

    # ── Validate PDF (optional) ───────────────────────────────────────────────
    pdf_bytes: Optional[bytes] = None
    pdf_filename: Optional[str] = None

    if pdf and pdf.filename:
        pdf_bytes = await pdf.read()
        pdf_filename = pdf.filename

        if len(pdf_bytes) > _PT_PDF_MAX_BYTES:
            size_kb = len(pdf_bytes) // 1024
            raise HTTPException(
                400,
                f"PDF is {size_kb} KB, which exceeds the 3 MB limit. "
                "Microsoft Graph's simple sendMail path rejects inline base64 "
                "attachments larger than ~3–4 MB. Please reduce the file size "
                "before uploading.",
            )

        # Check PDF magic bytes (%PDF)
        if not pdf_bytes[:4] == b"%PDF":
            raise HTTPException(400, "Attachment must be a PDF file")

    # ── Build HTML ────────────────────────────────────────────────────────────
    html_body = _build_patch_tuesday_html(subject, body)

    # ── Determine targets ─────────────────────────────────────────────────────
    if test:
        targets = [{
            "client_id":   None,
            "client_name": f"Test ({_PT_TEST_EMAIL})",
            "to":          [_PT_TEST_EMAIL],
            "cc":          [],
        }]
    else:
        if not client_ids:
            raise HTTPException(400, "Select at least one client")

        result = await db.execute(
            select(M.Client).where(M.Client.id.in_(client_ids))
        )
        clients = list(result.scalars().all())
        if not clients:
            raise HTTPException(404, "No matching clients found for the given IDs")

        targets = []
        for c in clients:
            to_addrs = [a.strip() for a in c.email.split(",") if a.strip()]
            cc_addrs = [a.strip() for a in (c.email_cc or "").split(",") if a.strip()]
            targets.append({
                "client_id":   c.id,
                "client_name": c.name,
                "to":          to_addrs,
                "cc":          cc_addrs,
            })

    # ── Send + log (partial-failure safe) ────────────────────────────────────
    loop    = asyncio.get_event_loop()
    results = []

    for target in targets:
        try:
            await loop.run_in_executor(
                None,
                _send_patch_tuesday_single,
                target["to"],
                target["cc"],
                subject,
                html_body,
                pdf_bytes,
                pdf_filename,
            )
            success      = True
            error_detail = None
            logger.info(
                "[PatchTuesday] Sent '%s' → %s (%s) by %s",
                subject, target["client_name"], ", ".join(target["to"]),
                current_user.username,
            )
        except Exception as exc:
            success      = False
            error_detail = str(exc)
            logger.error(
                "[PatchTuesday] Failed → %s: %s",
                target["client_name"], exc,
            )

        log_entry = M.PatchTuesdaySend(
            subject         = subject,
            client_id       = target["client_id"],
            client_name     = target["client_name"],
            recipient_email = ", ".join(target["to"]),
            success         = success,
            error_detail    = error_detail,
            triggered_by    = current_user.username,
            is_test         = test,
        )
        db.add(log_entry)
        await db.commit()

        results.append({
            "client_id":   target["client_id"],
            "client_name": target["client_name"],
            "email":       ", ".join(target["to"]),
            "success":     success,
            "error":       error_detail,
        })

    return {
        "ok":      all(r["success"] for r in results),
        "test":    test,
        "sent":    sum(1 for r in results if r["success"]),
        "failed":  sum(1 for r in results if not r["success"]),
        "results": results,
    }


@patch_tuesday_router.get("/sends", response_model=list)
async def patch_tuesday_history(
    limit: int = Query(default=100, le=500),
    _: M.User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    """Return the most recent Patch Tuesday send log entries, newest first."""
    q      = select(M.PatchTuesdaySend).order_by(desc(M.PatchTuesdaySend.sent_at)).limit(limit)
    result = await db.execute(q)
    rows   = result.scalars().all()
    return [
        {
            "id":              r.id,
            "sent_at":         r.sent_at.isoformat(),
            "subject":         r.subject,
            "client_id":       r.client_id,
            "client_name":     r.client_name,
            "recipient_email": r.recipient_email,
            "success":         r.success,
            "error_detail":    r.error_detail,
            "triggered_by":    r.triggered_by,
            "is_test":         r.is_test,
        }
        for r in rows
    ]
