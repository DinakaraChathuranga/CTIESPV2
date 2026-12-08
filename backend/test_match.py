import asyncio
from sqlalchemy import select
from sqlalchemy.orm import selectinload

async def main():
    from core.database import AsyncSessionLocal
    from models.db_models import CVE
    from services.matching.engine import match_cve_to_clients

    async with AsyncSessionLocal() as db:
        cve = (await db.execute(
            select(CVE).where(CVE.cve_ids == "CVE-2026-76457"))).scalar_one_or_none()
        if not cve:
            print("CVE not found"); return
        print("CVE:", cve.cve_ids, "| severity:", cve.severity)
        print("products:", cve.affected_products)
        print("cpe_strings:", cve.cpe_strings)
        print("Running match_cve_to_clients...")
        results = await match_cve_to_clients(cve, db)
        print("MATCHES RETURNED:", len(results))
        for r in results:
            print(f"  -> {r.client_name} | {r.method} | score={r.score} | assets={r.matched_assets}")

asyncio.run(main())
