# api/match_exclusions.py
"""Match exclusions: keywords / product names ignored by all automatic matching."""
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import require_admin, require_reader
from core.database import get_db
from models import db_models as M
from services.matching.exclusions import ExclusionSet, invalidate_cache, normalize

router = APIRouter(prefix="/match-exclusions", tags=["Match Exclusions"])


class ExclusionIn(BaseModel):
    keyword: str = Field(..., min_length=2, max_length=255)
    note: Optional[str] = Field(None, max_length=1000)
    enabled: bool = True

    @field_validator("keyword")
    @classmethod
    def _kw(cls, v):
        n = normalize(v)
        if len(n) < 2:
            raise ValueError("Keyword must have at least 2 letters or digits")
        return n


class ExclusionPatch(BaseModel):
    note: Optional[str] = Field(None, max_length=1000)
    enabled: Optional[bool] = None


async def _asset_names(db: AsyncSession):
    return (await db.execute(select(M.ClientAsset.asset_name))).scalars().all()


async def _impact(db: AsyncSession, keyword: str, asset_names=None) -> dict:
    ex = ExclusionSet([keyword])
    names = asset_names if asset_names is not None else await _asset_names(db)
    hit_assets = sorted({n for n in names if n and ex.asset_hit(n)})
    since = datetime.utcnow() - timedelta(days=30)
    cves = (await db.execute(
        select(M.CVE.cve_ids, M.CVE.title, M.CVE.affected_products, M.CVE.cpe_strings)
        .where(M.CVE.date_added >= since)
    )).all()

    class _C:  # light row wrapper for ExclusionSet.cve_hit
        def __init__(self, r):
            self.cve_ids, self.title, self.affected_products, self.cpe_strings = r

    hit_cves = [r.cve_ids for r in cves if ex.cve_hit(_C(r))]
    return {"assets_matched": len(hit_assets), "asset_examples": hit_assets[:10],
            "cves_last_30_days": len(hit_cves), "cve_examples": hit_cves[:10]}


def _out(e: M.MatchExclusion, asset_names=None) -> dict:
    d = {"id": e.id, "keyword": e.keyword, "note": e.note, "enabled": e.enabled,
         "created_by": e.created_by,
         "created_at": e.created_at.isoformat() + "Z" if e.created_at else None}
    if asset_names is not None:
        ex = ExclusionSet([e.keyword])
        d["assets_matched"] = len({n for n in asset_names if n and ex.asset_hit(n)})
    return d


@router.get("", response_model=list)
async def list_exclusions(_: M.User = Depends(require_reader), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(M.MatchExclusion).order_by(M.MatchExclusion.keyword))).scalars().all()
    names = await _asset_names(db)
    return [_out(e, names) for e in rows]


@router.get("/preview", response_model=dict)
async def preview_exclusion(keyword: str = Query(..., min_length=2, max_length=255),
                            _: M.User = Depends(require_reader), db: AsyncSession = Depends(get_db)):
    n = normalize(keyword)
    if len(n) < 2:
        raise HTTPException(422, "Keyword must have at least 2 letters or digits")
    return {"keyword": n, **(await _impact(db, n))}


@router.post("", response_model=dict, status_code=201)
async def create_exclusion(body: ExclusionIn, user: M.User = Depends(require_admin),
                           db: AsyncSession = Depends(get_db)):
    exists = await db.scalar(select(M.MatchExclusion).where(M.MatchExclusion.keyword == body.keyword))
    if exists:
        raise HTTPException(409, f"'{body.keyword}' is already in the list")
    e = M.MatchExclusion(keyword=body.keyword, note=body.note, enabled=body.enabled,
                         created_by=user.username)
    db.add(e)
    await db.commit()
    invalidate_cache()
    return _out(e, await _asset_names(db))


@router.patch("/{exclusion_id}", response_model=dict)
async def update_exclusion(exclusion_id: str, body: ExclusionPatch, _: M.User = Depends(require_admin),
                           db: AsyncSession = Depends(get_db)):
    e = await db.get(M.MatchExclusion, exclusion_id)
    if not e:
        raise HTTPException(404, "Exclusion not found")
    if body.note is not None:
        e.note = body.note
    if body.enabled is not None:
        e.enabled = body.enabled
    await db.commit()
    invalidate_cache()
    return _out(e, await _asset_names(db))


@router.delete("/{exclusion_id}", status_code=204)
async def delete_exclusion(exclusion_id: str, _: M.User = Depends(require_admin),
                           db: AsyncSession = Depends(get_db)):
    e = await db.get(M.MatchExclusion, exclusion_id)
    if not e:
        raise HTTPException(404, "Exclusion not found")
    await db.delete(e)
    await db.commit()
    invalidate_cache()
