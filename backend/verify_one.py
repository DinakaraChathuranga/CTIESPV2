import asyncio
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.orm import selectinload

async def main():
    from core.database import AsyncSessionLocal
    from models.db_models import Alert
    from core.config import settings
    from services.matching.verifier import verify_cve_asset_match

    aid = "f584735e-5fff-4a60-ae09-508ff2656c62"
    async with AsyncSessionLocal() as db:
        a = (await db.execute(
            select(Alert).options(selectinload(Alert.cve), selectinload(Alert.client))
            .where(Alert.id == aid))).scalar_one_or_none()
        if not a:
            print("NOT FOUND"); return
        cve, client = a.cve, a.client
        asset = (a.matched_assets or ["Unknown"])[0]
        r = await verify_cve_asset_match(
            cve_id=cve.cve_ids, title=cve.title or "", description=cve.description or "",
            affected_products=cve.affected_products or [], cpe_strings=cve.cpe_strings or [],
            vuln_type=cve.vuln_type or "", asset_name=asset, client_name=client.name,
            match_method=a.match_method or "", match_score=float(a.match_score or 0))
        verdict = (r.get("verdict") or "").upper()
        conf = r.get("confidence")
        reason = r.get("reason")
        for f, v in {
            "ai_verdict": verdict, "ai_confidence": conf,
            "ai_reason": reason, "ai_recommended_action": r.get("recommended_action"),
            "ai_verified_at": datetime.utcnow(), "ai_verified_by": "manual-fix",
            "ai_model": settings.OPENAI_MODEL,
        }.items():
            if hasattr(a, f): setattr(a, f, v)
        await db.commit()
        print("VERDICT:", verdict, "| CONF:", conf)
        print("REASON:", reason)

asyncio.run(main())
