# services/matching/alert_factory.py
"""
Centralised alert creation — used by all Celery tasks and API routes.
Handles the unique-constraint on (cve_id, client_id) gracefully.
"""
import logging
from typing import List, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from models.db_models import Alert, CVE
from services.matching.engine import match_cve_to_clients
from services.matching.semantic_matcher import MatchResult

logger = logging.getLogger(__name__)


async def create_alerts_for_cve(
    cve: CVE,
    db: AsyncSession,
    batch_id: Optional[str] = None,
    batch_label: Optional[str] = None,
) -> Tuple[int, List[dict]]:
    """
    Run the matching engine for a single CVE and create Alert rows.

    Returns:
        (alerts_created_count, list of match dicts)

    Silently skips alerts that already exist (unique constraint on cve_id+client_id).
    """
    matches: List[MatchResult] = await match_cve_to_clients(cve, db)
    created = 0
    match_summaries = []

    for match in matches:
        # Check if alert already exists before inserting
        existing = await db.execute(
            select(Alert).where(
                Alert.cve_id == cve.id,
                Alert.client_id == match.client_id,
            )
        )
        if existing.scalar_one_or_none():
            continue

        safe_score = min(float(match.score or 0), 1.0)

        alert = Alert(
            cve_id=cve.id,
            client_id=match.client_id,
            match_method=match.method,
            match_score=safe_score,
            raw_match_score=safe_score,
            boosted_match_score=safe_score,
            match_decision=(
                "confirmed_match" if match.method == "cpe" else "needs_review"
            ),
            match_reason=(
                "CPE/product match found."
                if match.method == "cpe"
                else "Semantic product similarity matched. Analyst review recommended."
            ),
            matched_assets=match.matched_assets,
            matched_cpes=match.matched_cpes,
            batch_id=batch_id,
            batch_label=batch_label,
        )
        db.add(alert)
        try:
            await db.flush()   # catch constraint error per-row
            created += 1
            match_summaries.append(match.to_dict())
            logger.info(
                "[Alert] Created for CVE=%s → client=%s method=%s score=%.3f",
                cve.cve_ids,
                match.client_name,
                match.method,
                safe_score,
            )
        except IntegrityError:
            await db.rollback()
            logger.debug(
                "[Alert] Duplicate skipped: CVE=%s client=%s",
                cve.cve_ids,
                match.client_id,
            )

    if created:
        await db.commit()

    return created, match_summaries


async def create_alerts_for_cve_list(
    cves: List[CVE],
    db: AsyncSession,
    batch_id: Optional[str] = None,
    batch_label: Optional[str] = None,
) -> Tuple[int, int]:
    """
    Batch alert creation for a list of CVEs.
    Returns (total_alerts_created, cves_with_matches).
    """
    total_alerts = 0
    cves_matched = 0

    for cve in cves:
        count, _ = await create_alerts_for_cve(cve, db, batch_id=batch_id, batch_label=batch_label)
        if count:
            total_alerts += count
            cves_matched += 1

    return total_alerts, cves_matched
