# workers/tasks.py
"""
Celery background tasks.
All tasks follow the same pattern:
  1. Create a fresh asyncio event loop (Celery workers are sync)
  2. Open an AsyncSession inside the task
  3. Run the actual async logic
  4. Write a PollLog row on completion
"""
import asyncio
import logging
import time
import os
import uuid
from datetime import datetime

from workers.celery_app import app
from core.config import settings

logger = logging.getLogger(__name__)


# ─── Event-loop helper ────────────────────────────────────────────────────────

def _run(coro):
    """Run an async coroutine from a synchronous Celery task."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_closed():
            raise RuntimeError("closed")
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    return loop.run_until_complete(coro)


async def _write_poll_log(source, new_cves, new_alerts, duration, error=None):
    from core.database import AsyncSessionLocal
    from models.db_models import PollLog
    async with AsyncSessionLocal() as db:
        db.add(PollLog(
            source=source, new_cves=new_cves, new_alerts=new_alerts,
            duration_seconds=round(duration, 2), error=error,
        ))
        await db.commit()


# ─── Generic feed-poll runner ─────────────────────────────────────────────────

async def _run_feed_poll(source: str, poll_fn):
    from core.database import AsyncSessionLocal
    from models.db_models import PollLog, CVE
    from sqlalchemy import select
    from services.ingestion.normalizer import upsert_cves
    from services.matching.alert_factory import create_alerts_for_cve_list

    start = time.time()
    new_cves_total = 0
    new_alerts_total = 0
    error_msg = None

    # Batch tag — all alerts from this poll run share the same batch_id
    batch_id = str(uuid.uuid4())
    batch_label = f"{source.upper()} {datetime.utcnow().strftime('%Y-%m-%d %H:%M')} UTC"

    auto_alert_ids = []
    borderline_cve_ids = []
    async with AsyncSessionLocal() as db:
        try:
            # Get last successful poll time for this source
            result = await db.execute(
                select(PollLog)
                .where(PollLog.source == source, PollLog.error.is_(None))
                .order_by(PollLog.run_at.desc())
                .limit(1)
            )
            last_log = result.scalar_one_or_none()
            since = last_log.run_at if last_log else None

            # Fetch from external source
            normalized_list = await poll_fn(since=since)

            # Persist + EPSS-enrich new CVEs
            new_cves_total, skipped = await upsert_cves(normalized_list, db)
            logger.info(f"[{source}] {new_cves_total} new CVEs, {skipped} skipped/updated")

            # Run asset matching on the newly-ingested CVEs only
            if new_cves_total > 0:
                result = await db.execute(
                    select(CVE)
                    .where(CVE.source == source)
                    .order_by(CVE.date_added.desc())
                    .limit(new_cves_total)
                )
                recent_cves = result.scalars().all()
                new_alerts_total, _ = await create_alerts_for_cve_list(
                    recent_cves, db,
                    batch_id=batch_id, batch_label=batch_label,
                )
                logger.info(f"[{source}] {new_alerts_total} alerts created (batch {batch_id[:8]})")

                # Collect high-confidence alerts for auto-pipeline
                if new_alerts_total > 0:
                    from models.db_models import Alert
                    hc = await db.execute(
                        select(Alert)
                        .where(
                            Alert.batch_id == batch_id,
                            Alert.match_score >= 0.95,
                            Alert.status == "pending",
                        )
                        .limit(100)
                    )
                    auto_alert_ids = [str(a.id) for a in hc.scalars().all()]
                    if auto_alert_ids:
                        logger.info(f"[{source}] {len(auto_alert_ids)} alerts queued for auto-pipeline")

                # Collect CVE IDs for borderline AI matching
                borderline_cve_ids = [str(c.id) for c in recent_cves]

        except Exception as e:
            error_msg = str(e)
            logger.error(f"[{source} task] Error: {e}", exc_info=True)

    # Trigger auto-pipeline outside db session
    for aid in auto_alert_ids:
        auto_process_alert_task.delay(aid)

    # Trigger AI borderline matching for each new CVE. Off by default: until
    # the queue fix this task was never consumed (it went to the unused
    # "celery" queue), and it makes up to AI_ASSET_MATCH_CAP gpt-4o calls per
    # CVE. The 3-hourly batched AI screening covers the same need more cheaply.
    if settings.AI_BORDERLINE_ENABLED:
        for cve_id in borderline_cve_ids:
            ai_borderline_match_task.delay(cve_id)

    duration = time.time() - start
    await _write_poll_log(source, new_cves_total, new_alerts_total, duration, error_msg)
    return {"source": source, "new_cves": new_cves_total, "new_alerts": new_alerts_total}


# ─── Feed tasks ───────────────────────────────────────────────────────────────

@app.task(name="workers.tasks.poll_nvd_task", bind=True, max_retries=2,
          autoretry_for=(Exception,), retry_backoff=True, retry_backoff_max=60)
def poll_nvd_task(self):
    from services.ingestion.nvd_poller import poll_nvd
    return _run(_run_feed_poll("nvd", poll_nvd))


@app.task(name="workers.tasks.poll_cisa_task", bind=True, max_retries=2,
          autoretry_for=(Exception,), retry_backoff=True, retry_backoff_max=60)
def poll_cisa_task(self):
    from services.ingestion.cisa_kev import poll_cisa_kev
    return _run(_run_feed_poll("cisa_kev", poll_cisa_kev))


@app.task(name="workers.tasks.poll_rss_task", bind=True, max_retries=2,
          autoretry_for=(Exception,), retry_backoff=True, retry_backoff_max=60)
def poll_rss_task(self):
    from services.ingestion.rss_feeds import poll_rss_feeds
    return _run(_run_feed_poll("rss", poll_rss_feeds))


@app.task(name="workers.tasks.poll_epss_task", bind=True, max_retries=2)
def poll_epss_task(self):
    """Refresh EPSS scores for CVEs that are missing them."""
    async def _refresh():
        from core.database import AsyncSessionLocal
        from models.db_models import CVE
        from services.ingestion.epss import fetch_epss_scores, compute_priority_score
        from sqlalchemy import select

        start = time.time()
        updated = 0
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(CVE).where(CVE.epss_score.is_(None)).limit(500)
            )
            cves = result.scalars().all()
            if cves:
                epss_data = await fetch_epss_scores([c.cve_ids for c in cves])
                for cve in cves:
                    ep = epss_data.get(cve.cve_ids)
                    if ep:
                        cve.epss_score      = ep["epss"]
                        cve.epss_percentile = ep["percentile"]
                        cve.priority_score  = compute_priority_score(
                            cve.cvss_score, ep["epss"], cve.is_kev, cve.severity
                        )
                        db.add(cve)
                        updated += 1
                if updated:
                    await db.commit()
        await _write_poll_log("epss", 0, 0, time.time() - start)
        logger.info(f"[EPSS task] Updated {updated} CVEs")
        return {"updated": updated}

    return _run(_refresh())


# ─── Report generation ────────────────────────────────────────────────────────

@app.task(name="workers.tasks.generate_report_task", bind=True, max_retries=1,
          time_limit=300, soft_time_limit=270)
def generate_report_task(self, alert_id: str):
    """Generate AI report + DOCX document for an approved alert."""
    async def _generate():
        from core.database import AsyncSessionLocal
        from models.db_models import Alert, Report
        from services.reporting.report_writer import generate_report_data
        from services.reporting.docx_generator import generate_docx
        from sqlalchemy import select

        async with AsyncSessionLocal() as db:
            result = await db.execute(select(Alert).where(Alert.id == alert_id))
            alert = result.scalar_one_or_none()
            if not alert:
                raise ValueError(f"Alert {alert_id} not found")

            cve, client = alert.cve, alert.client
            if not cve or not client:
                raise ValueError(f"Alert {alert_id} missing CVE or client")

            logger.info(f"[Report] Generating: {cve.cve_ids} → {client.name}")

            # Step 1 — AI generation with Postgres RAG
            report_data, rag_filenames = await generate_report_data(cve, client, alert)
            # Guarantee identity fields regardless of LLM output (prevents blank CVE ID/title)
            report_data["cve_ids"] = cve.cve_ids
            if not report_data.get("title"):
                report_data["title"] = cve.title or cve.cve_ids
            if not report_data.get("severity"):
                report_data["severity"] = cve.severity

            # Step 2 — DOCX rendering
            alert_number = report_data.get("alert_number", "ADVISORY")
            
            # Ensure the output directory exists
            os.makedirs(settings.REPORT_OUTPUT_DIR, exist_ok=True)
            
            # Generate the docx filename and output path
            pdf_filename = f"{alert_number}_advisory.docx"
            pdf_path = os.path.join(settings.REPORT_OUTPUT_DIR, pdf_filename)
            
            # Call the updated DOCX generator
            generate_docx(report_data, client.name, alert_number, pdf_path)

            # Step 3 — Upsert report row (handles regeneration)
            existing = (await db.execute(
                select(Report).where(Report.alert_id == alert.id)
            )).scalar_one_or_none()

            # Note: We keep the DB columns named pdf_path and pdf_filename to avoid schema migrations,
            # but they now store the .docx file references.
            if existing:
                existing.alert_number      = alert_number
                existing.report_data       = report_data
                existing.pdf_path          = pdf_path
                existing.pdf_filename      = pdf_filename
                existing.rag_examples_used = rag_filenames
                existing.status            = "draft"
                existing.generated_at      = datetime.utcnow()
                db.add(existing)
                report_id = existing.id
            else:
                new_report = Report(
                    alert_id=alert.id, cve_id=cve.id, client_id=client.id,
                    alert_number=alert_number, report_data=report_data,
                    pdf_path=pdf_path, pdf_filename=pdf_filename,
                    rag_examples_used=rag_filenames,
                )
                db.add(new_report)
                await db.flush()
                report_id = new_report.id

            await db.commit()
            logger.info(
                f"[Report] Done: {alert_number} | DOCX: {pdf_filename} "
                f"| RAG examples: {len(rag_filenames)}"
            )

            # ── Auto-send the email immediately — no orphan drafts ──
            try:
                from api.routes import _send_report_email
                from sqlalchemy.orm import selectinload
                send_q = await db.execute(
                    select(Report)
                    .options(selectinload(Report.client))
                    .where(Report.id == report_id)
                )
                report_to_send = send_q.scalar_one()
                if report_to_send.client and (report_to_send.client.email or "").strip():
                    _send_report_email(report_to_send)
                    report_to_send.status = "sent"
                    report_to_send.sent_at = datetime.utcnow()
                    await db.commit()
                    logger.info(f"[Report] Auto-sent: {alert_number} -> {report_to_send.client.email}")
                else:
                    logger.warning(f"[Report] Cannot auto-send {alert_number}: no client email")
            except Exception as send_err:
                logger.error(f"[Report] Auto-send failed for {alert_number}: {send_err}")

            return {"report_id": report_id, "alert_number": alert_number,
                    "docx": pdf_filename, "rag_used": rag_filenames}

    return _run(_generate())



# ─── Full CVE re-matching ─────────────────────────────────────────────────────

@app.task(name="workers.tasks.rematch_all_cves_task", time_limit=3600, soft_time_limit=3500)
def rematch_all_cves_task():
    """Re-run matching for all existing HIGH/CRITICAL CVEs with current threshold."""
    async def _rematch():
        from core.database import AsyncSessionLocal
        from services.matching.engine import rematch_all_cves
        async with AsyncSessionLocal() as db:
            result = await rematch_all_cves(db)
        return result
    return _run(_rematch())

# ─── AI borderline matching ───────────────────────────────────────────────────

@app.task(name="workers.tasks.ai_borderline_match_task", bind=True, max_retries=0,
          time_limit=600, soft_time_limit=570)
def ai_borderline_match_task(self, cve_db_id: str):
    """
    For a single CVE: collect borderline candidates (0.60 ≤ sim < threshold),
    call the Azure AI verifier, and create pending alerts for MATCHED pairs.

    The alert is created with ai_verdict pre-populated so the analyst can approve
    immediately after reviewing it (no separate AI Verify step needed).
    """
    async def _borderline():
        from core.database import AsyncSessionLocal
        from models.db_models import CVE, Alert
        from services.matching.engine import collect_borderline_candidates
        from services.matching.verifier import verify_cve_asset_match
        from sqlalchemy import select
        from sqlalchemy.exc import IntegrityError

        async with AsyncSessionLocal() as db:
            cve_result = await db.execute(select(CVE).where(CVE.id == cve_db_id))
            cve = cve_result.scalar_one_or_none()
            if not cve:
                logger.warning("[AIBorderline] CVE %s not found", cve_db_id)
                return {"matched": 0, "checked": 0}

            candidates = await collect_borderline_candidates(cve, db, lower_bound=0.60)
            cap = settings.AI_ASSET_MATCH_CAP
            candidates = candidates[:cap]

            if not candidates:
                return {"cve": cve.cve_ids, "matched": 0, "checked": 0}

            logger.info(
                "[AIBorderline] CVE %s — %d candidates (cap=%d)",
                cve.cve_ids, len(candidates), cap,
            )

            matched = 0
            checked = 0
            now = datetime.utcnow()

            for cand in candidates:
                checked += 1
                verif = await verify_cve_asset_match(
                    cve_id=cve.cve_ids,
                    title=cve.title or "",
                    description=cve.description or "",
                    affected_products=cve.affected_products or [],
                    cpe_strings=cve.cpe_strings or [],
                    vuln_type=cve.vuln_type or "",
                    asset_name=cand["asset_name"],
                    client_name=cand["client_name"],
                    match_method="ai_asset_match",
                    match_score=cand["raw_sim"],
                )

                verdict = (verif.get("verdict") or "").upper()
                logger.debug(
                    "[AIBorderline] %s vs %s / %s → %s",
                    cve.cve_ids, cand["client_name"], cand["asset_name"], verdict,
                )

                if verdict != "MATCHED":
                    continue

                confidence = verif.get("confidence") or 0.0
                alert = Alert(
                    cve_id=cve.id,
                    client_id=cand["client_id"],
                    status="pending",
                    match_method="ai_asset_match",
                    match_score=cand["effective_score"],
                    raw_match_score=cand["raw_sim"],
                    boosted_match_score=cand["effective_score"],
                    match_decision="ai_borderline_match",
                    match_reason=(
                        f"Borderline semantic similarity ({cand['raw_sim']:.3f}) confirmed by "
                        f"AI verifier (confidence {confidence:.0%})."
                    ),
                    matched_assets=[cand["asset_name"]],
                    matched_cpes=[],
                    ai_verdict=verdict,
                    ai_confidence=confidence,
                    ai_reason=verif.get("reason"),
                    ai_recommended_action=verif.get("recommended_action"),
                    ai_verified_at=now,
                    ai_verified_by="ai-asset-match",
                    ai_model=settings.AZURE_OPENAI_DEPLOYMENT,
                )
                try:
                    async with db.begin_nested():
                        db.add(alert)
                        await db.flush()
                    matched += 1
                    logger.info(
                        "[AIBorderline] MATCHED alert created: %s → %s / %s (sim=%.3f)",
                        cve.cve_ids, cand["client_name"], cand["asset_name"], cand["raw_sim"],
                    )
                except IntegrityError:
                    logger.debug(
                        "[AIBorderline] Duplicate skipped: %s / %s",
                        cand["client_name"], cand["asset_name"],
                    )

            if matched:
                await db.commit()

            logger.info(
                "[AIBorderline] Done: CVE=%s checked=%d matched=%d",
                cve.cve_ids, checked, matched,
            )
            return {"cve": cve.cve_ids, "checked": checked, "matched": matched}

    return _run(_borderline())


# ─── Asset embedding ──────────────────────────────────────────────────────────

@app.task(name="workers.tasks.embed_assets_task")
def embed_assets_task():
    """Batch-embed client assets that don't have vector embeddings yet."""
    async def _embed():
        from core.database import AsyncSessionLocal
        from services.matching.engine import embed_all_assets
        async with AsyncSessionLocal() as db:
            count = await embed_all_assets(db)
        return {"embedded": count}
    return _run(_embed())

# ─── Auto-pipeline ────────────────────────────────────────────────────────────

@app.task(name="workers.tasks.auto_process_alert_task", bind=True, max_retries=1,
          time_limit=600, soft_time_limit=570)
def auto_process_alert_task(self, alert_id: str):
    """Auto-pipeline: AI verify → generate report → send email (score >= 0.95 only)."""
    async def _auto():
        import os
        from core.database import AsyncSessionLocal
        from models.db_models import Alert, Report
        from sqlalchemy import select
        from sqlalchemy.orm import selectinload
        from services.matching.verifier import verify_cve_asset_match
        from services.reporting.report_writer import generate_report_data
        from services.reporting.docx_generator import generate_docx
        from api.routes import _send_report_email

        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Alert)
                .options(selectinload(Alert.cve), selectinload(Alert.client))
                .where(Alert.id == alert_id)
            )
            alert = result.scalar_one_or_none()
            if not alert or alert.status != "pending":
                logger.info(f"[AutoPipeline] Skipping {alert_id}: not found or not pending")
                return

            cve, client = alert.cve, alert.client
            if not cve or not client:
                logger.error(f"[AutoPipeline] Alert {alert_id} missing CVE or client")
                return

            # Per-client gate: only run auto-pipeline if client has opted in
            if not getattr(client, "auto_send", False):
                logger.info(
                    f"[AutoPipeline] Skipping {alert_id}: client '{client.name}' "
                    f"has auto_send=False — set via Clients > edit to enable"
                )
                return

            asset_name = (alert.matched_assets or ["Unknown asset"])[0]
            score = float(alert.match_score or 0)

            # Early exit: skip if no email — saves OpenAI calls
            if not (client.email or "").strip():
                logger.warning(f"[AutoPipeline] Skipping {alert_id}: client '{client.name}' has no email — saving OpenAI calls")
                return

            # Early exit: Windows-related CVEs require manual analyst verification
            def _is_windows_cve(cve_obj):
                """Detect Windows-related CVEs from products, CPEs, title, and description."""
                haystack = " ".join([
                    " ".join(cve_obj.affected_products or []),
                    " ".join(cve_obj.cpe_strings or []),
                    cve_obj.title or "",
                    cve_obj.description or "",
                ]).lower()
                # Windows-specific keywords (avoid generic "microsoft" which matches Office, Edge, etc.)
                windows_indicators = [
                    "windows", "win32", "win64", "win10", "win11",
                    "microsoft windows", "windows server",
                    "cpe:2.3:o:microsoft:windows",
                ]
                return any(kw in haystack for kw in windows_indicators)

            # Also detect Microsoft Office and Edge
            def _ms_product_match(cve_obj):
                haystack = " ".join([
                    " ".join(cve_obj.affected_products or []),
                    " ".join(cve_obj.cpe_strings or []),
                    cve_obj.title or "",
                    cve_obj.description or "",
                ]).lower()
                if "microsoft office" in haystack or "ms office" in haystack or "cpe:2.3:a:microsoft:office" in haystack:
                    return "Office"
                if "microsoft edge" in haystack or "cpe:2.3:a:microsoft:edge" in haystack:
                    return "Edge"
                return None

            ms_product = _ms_product_match(cve)
            hold_reason = None
            from services.matching.exclusions import load_exclusions
            _excl = await load_exclusions(db)
            _excl_hit = _excl.cve_hit(cve) or next(
                (k for k in map(_excl.asset_hit, alert.matched_assets or []) if k), None)
            if _excl_hit:
                hold_reason = f"Excluded keyword '{_excl_hit}'"
            elif _is_windows_cve(cve):
                hold_reason = "Windows-related"
            elif ms_product:
                hold_reason = f"Microsoft {ms_product}"

            if hold_reason:
                logger.info(
                    f"[AutoPipeline] Holding {alert_id} for manual review: "
                    f"{hold_reason} CVE {cve.cve_ids} requires analyst verification"
                )
                marker = f"[Auto-pipeline] Held for manual review: {hold_reason} CVE."
                if not alert.notes or marker not in alert.notes:
                    alert.notes = (alert.notes + "\n" if alert.notes else "") + marker
                    await db.commit()
                return

            logger.info(f"[AutoPipeline] Starting: {cve.cve_ids} → {client.name} (score={score:.2f})")

            # ── Step 1: AI verification ───────────────────────────────────────
            verif = await verify_cve_asset_match(
                cve_id=cve.cve_ids, title=cve.title or "",
                description=cve.description or "",
                affected_products=cve.affected_products or [],
                cpe_strings=cve.cpe_strings or [],
                vuln_type=cve.vuln_type or "",
                asset_name=asset_name, client_name=client.name,
                match_method=alert.match_method or "", match_score=score,
            )

            verdict = (verif.get("verdict") or "").upper()
            logger.info(f"[AutoPipeline] AI verdict: {verdict} for {alert_id}")

            # An API failure (quota, outage, bad key) is not a verdict: leave the
            # alert pending for an analyst instead of auto-rejecting it.
            if verif.get("error") or verdict == "ERROR":
                marker = f"[Auto-pipeline] AI verification failed, left pending: {verif.get('reason') or verif.get('error')}"
                alert.notes = (alert.notes + "\n" if alert.notes else "") + marker[:500]
                await db.commit()
                logger.warning(f"[AutoPipeline] Verification error for {alert_id}; alert left pending")
                return

            for field, value in {
                "ai_verdict": verdict,
                "ai_confidence": verif.get("confidence"),
                "ai_reason": verif.get("reason"),
                "ai_recommended_action": verif.get("recommended_action"),
                "ai_verified_at": datetime.utcnow(),
                "ai_verified_by": "auto-pipeline",
                "ai_model": settings.OPENAI_MODEL,
            }.items():
                if hasattr(alert, field):
                    setattr(alert, field, value)

            if verdict not in ("APPROVED", "MATCHED"):
                alert.status = "rejected"
                await db.commit()
                logger.info(f"[AutoPipeline] Alert {alert_id} not approved, stopping")
                return

            if hasattr(alert, "status"):
                alert.status = "approved"
            await db.commit()

            # ── Step 2: Generate report ───────────────────────────────────────
            logger.info(f"[AutoPipeline] Generating report for {alert_id}")
            report_data, rag_filenames = await generate_report_data(cve, client, alert)
            # Guarantee identity fields regardless of LLM output (prevents blank CVE ID/title)
            report_data["cve_ids"] = cve.cve_ids
            if not report_data.get("title"):
                report_data["title"] = cve.title or cve.cve_ids
            if not report_data.get("severity"):
                report_data["severity"] = cve.severity
            alert_number = report_data.get("alert_number", "ADVISORY")

            os.makedirs(settings.REPORT_OUTPUT_DIR, exist_ok=True)
            docx_filename = f"{alert_number}_advisory.docx"
            docx_path = os.path.join(settings.REPORT_OUTPUT_DIR, docx_filename)
            generate_docx(report_data, client.name, alert_number, docx_path)

            existing = (await db.execute(
                select(Report).where(Report.alert_id == alert.id)
            )).scalar_one_or_none()

            if existing:
                existing.alert_number = alert_number
                existing.report_data  = report_data
                existing.pdf_path     = docx_path
                existing.pdf_filename = docx_filename
                existing.rag_examples_used = rag_filenames
                existing.status       = "draft"
                existing.generated_at = datetime.utcnow()
                db.add(existing)
                report_obj = existing
            else:
                report_obj = Report(
                    alert_id=alert.id, cve_id=cve.id, client_id=client.id,
                    alert_number=alert_number, report_data=report_data,
                    pdf_path=docx_path, pdf_filename=docx_filename,
                    rag_examples_used=rag_filenames,
                )
                db.add(report_obj)

            await db.flush()
            await db.commit()
            await db.refresh(report_obj, ["client"])
            logger.info(f"[AutoPipeline] Report ready: {alert_number}")

            # ── Step 3: Send email ────────────────────────────────────────────
            if client.email:
                try:
                    _send_report_email(report_obj)
                    report_obj.status = "sent"
                    report_obj.sent_at = datetime.utcnow()
                    await db.commit()
                    logger.info(f"[AutoPipeline] Email sent: {alert_number} → {client.email}")
                except Exception as e:
                    logger.error(f"[AutoPipeline] Email failed for {alert_number}: {e}")
            else:
                logger.warning(f"[AutoPipeline] No email for {client.name}, saved as draft")

    return _run(_auto())


# ─── Custom report scheduler ──────────────────────────────────────────────────

@app.task(name="workers.tasks.dispatch_report_schedules_task", time_limit=900, soft_time_limit=840)
def dispatch_report_schedules_task():
    """Send every report schedule whose next run time has passed."""
    async def _dispatch():
        from core.database import AsyncSessionLocal
        from services.reporting.scheduler import dispatch_due
        async with AsyncSessionLocal() as db:
            sent = await dispatch_due(db)
        if sent:
            logger.info(f"[ReportScheduler] Dispatched {sent} schedule(s)")
        return {"dispatched": sent}
    return _run(_dispatch())


# ─── Scheduled AI screening of new CVEs ───────────────────────────────────────

AI_SCREEN_LOCK = "cti:ai_screen:lock"


@app.task(name="workers.tasks.ai_screen_cves_task", time_limit=3 * 3600, soft_time_limit=3 * 3600 - 120)
def ai_screen_cves_task(force: bool = False):
    """Send newly ingested, not-yet-screened CVEs to a cheap model to check them against client assets."""
    if not settings.AI_SCREEN_ENABLED and not force:
        logger.info("[AIScreen] Disabled (AI_SCREEN_ENABLED=false)")
        return {"skipped": "disabled"}

    lock = None
    try:
        import redis as _redis
        lock = _redis.from_url(settings.REDIS_URL).lock(AI_SCREEN_LOCK, timeout=3 * 3600, blocking=False)
        if not lock.acquire(blocking=False):
            logger.info("[AIScreen] Another run is in progress; skipping")
            return {"skipped": "locked"}
    except Exception as e:  # Redis trouble should not stop screening
        logger.warning(f"[AIScreen] Could not take lock: {e}")
        lock = None

    async def _screen():
        from core.database import AsyncSessionLocal
        from services.matching.ai_screen import screen_new_cves

        start = time.time()
        error = None
        stats = {}
        try:
            async with AsyncSessionLocal() as db:
                stats = await screen_new_cves(db)
        except Exception as e:
            error = str(e)
            logger.error(f"[AIScreen] Run failed: {e}", exc_info=True)
        if error is None and stats.get("cves", 0) and stats.get("screened", 0) == 0:
            error = f"All {stats['failed']} CVE(s) failed screening; check OpenAI key/model"
        await _write_poll_log("ai_screen", stats.get("screened", 0), stats.get("alerts_created", 0),
                              time.time() - start, error)
        if error:
            try:
                from services.notifications import send_admin_alert
                async with AsyncSessionLocal() as db:
                    await send_admin_alert(db, "openai", "Scheduled AI CVE screening failed", error)
            except Exception:
                pass
        return stats

    try:
        return _run(_screen())
    finally:
        if lock is not None:
            try:
                lock.release()
            except Exception:
                pass
