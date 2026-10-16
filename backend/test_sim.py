import asyncio
from sqlalchemy import select
from sqlalchemy.orm import selectinload

async def main():
    from core.database import AsyncSessionLocal
    from models.db_models import CVE, ClientAsset, Client
    from services.matching.semantic_matcher import embed_one
    import numpy as np

    async with AsyncSessionLocal() as db:
        # Embed the CVE product name
        cve_text = "Cisco NX-OS Software"
        cve_vec = np.array(embed_one(cve_text))

        # Pull Sagt NX-OS assets with embeddings
        q = await db.execute(
            select(ClientAsset.asset_name, ClientAsset.embedding)
            .join(Client, ClientAsset.client_id == Client.id)
            .where(ClientAsset.asset_name.ilike("%nx%"))
        )
        rows = q.all()
        print(f"CVE product: {cve_text!r}")
        print(f"Comparing against {len(rows)} NX/NXOS assets:\n")
        scored = []
        for name, emb in rows:
            if emb is None:
                continue
            av = np.array(emb)
            sim = float(np.dot(cve_vec, av) / (np.linalg.norm(cve_vec) * np.linalg.norm(av)))
            scored.append((sim, name))
        for sim, name in sorted(scored, reverse=True)[:15]:
            flag = "  <-- would PASS 0.95" if sim >= 0.95 else ("  (passes 0.80)" if sim >= 0.80 else "")
            print(f"  {sim:.3f}  {name}{flag}")

asyncio.run(main())
