import asyncio, traceback
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.orm import selectinload

async def main():
    from core.database import AsyncSessionLocal
    from models.db_models import Alert
    from core.config import settings
    from services.matching.verifier import verify_cve_asset_match

    ids = ["4d649eb2-7c73-4890-9723-fe94327a1d59",
           "3a7597cb-78e0-4f4a-9b99-9c510965fb2a"]
    async with AsyncSessionLocal() as db:
        for aid in ids:
            q = await db.execute(
                select(Alert).options(selectinload(Alert.cve), selectinload(Alert.client))
                .where(Alert.id == aid))
            a = q.scalar_one_or_none()
            if not a:
                print(aid, "NOT FOUND"); continue
            cve, client = a.cve, a.client
            asset = (a.matched_assets or ["Unknown"])[0]

            r = await verify_cve_asset_match(
                cve_id=cve.cve_ids, title=cve.title or "",
                description=cve.description or "",
                affected_products=cve.affected_products or [],
                cpe_strings=cve.cpe_strings or [],
                vuln_type=cve.vuln_type or "",
                asset_name=asset, client_name=client.name,
                match_method=a.match_method or "",
                match_score=float(a.match_score or 0))

            verdict = (r.get("verdict") or "").upper()
            conf = r.get("confidence")
            reason = r.get("reason") or ""

            for f, v in {
                "ai_verdict": verdict, "ai_confidence": conf,
                "ai_reason": reason,
                "ai_recommended_action": r.get("recommended_action"),
                "ai_verified_at": datetime.utcnow(),
                "ai_verified_by": "manual-pre-check",
                "ai_model": settings.OPENAI_MODEL,
            }.items():
                if hasattr(a, f): setattr(a, f, v)

            print("="*60)
            print(cve.cve_ids, "->", client.name, "(asset:", asset + ")")
            print("  VERDICT:   ", verdict)
            print("  CONFIDENCE:", conf)
            print("  REASON:    ", reason)
            print("  ACTION:    ", (r.get("recommended_action") or "")[:200])

        await db.commit()
        print("="*60)
        print("Verdicts saved to DB.")

try:
    asyncio.run(main())
except Exception:
    traceback.print_exc()
