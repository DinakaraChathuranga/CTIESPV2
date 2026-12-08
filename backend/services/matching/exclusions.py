"""
Global match exclusions: keywords / product names ignored by automatic matching.

Applied by local (CPE + semantic) matching, borderline AI matching, the
scheduled AI screening and the auto-pipeline. A keyword matches as a whole
word or phrase, case-insensitive, with "_", "-", "/" and ":" treated as spaces,
so "microsoft" matches "Microsoft Exchange" and "cpe:2.3:a:microsoft:edge"
but not "microsoftly".

CVE side:  affected products, CPE vendor + product, and the title.
Asset side: the asset name.

The list is cached in-process for CACHE_SECONDS, so the worker picks up
changes made in the UI within a minute.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Iterable, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

CACHE_SECONDS = 60
_cache: dict = {"at": 0.0, "value": None}


def normalize(text: str) -> str:
    text = (text or "").lower()
    text = re.sub(r"[_\-/:\\|,;()\[\]]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _cpe_vendor_product(cpe: str) -> str:
    parts = (cpe or "").split(":")
    # cpe:2.3:part:vendor:product:version...
    if len(parts) >= 5 and parts[0] == "cpe":
        return f"{parts[3]} {parts[4]}"
    return cpe or ""


@dataclass
class ExclusionSet:
    keywords: List[str] = field(default_factory=list)
    _patterns: list = field(default_factory=list, repr=False)

    def __post_init__(self):
        seen, kws = set(), []
        for k in self.keywords:
            n = normalize(k)
            if n and n not in seen:
                seen.add(n)
                kws.append(n)
        self.keywords = kws
        self._patterns = [
            (k, re.compile(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])")) for k in kws
        ]

    def __bool__(self) -> bool:
        return bool(self.keywords)

    def match_text(self, text: str) -> Optional[str]:
        if not self._patterns:
            return None
        t = normalize(text)
        for k, p in self._patterns:
            if p.search(t):
                return k
        return None

    def cve_hit(self, cve) -> Optional[str]:
        """Return the keyword that excludes this CVE, or None."""
        if not self._patterns:
            return None
        hay = " | ".join([
            " | ".join(str(p) for p in (getattr(cve, "affected_products", None) or []) if p),
            " | ".join(_cpe_vendor_product(c) for c in (getattr(cve, "cpe_strings", None) or []) if c),
            getattr(cve, "title", None) or "",
        ])
        return self.match_text(hay)

    def asset_hit(self, asset_name: str) -> Optional[str]:
        return self.match_text(asset_name or "")

    def filter_assets(self, assets: Iterable, name=lambda a: a.asset_name) -> list:
        return [a for a in assets if not self.asset_hit(name(a))]


async def load_exclusions(db: AsyncSession, use_cache: bool = True) -> ExclusionSet:
    if use_cache and _cache["value"] is not None and time.monotonic() - _cache["at"] < CACHE_SECONDS:
        return _cache["value"]
    from models.db_models import MatchExclusion
    rows = (await db.execute(
        select(MatchExclusion.keyword).where(MatchExclusion.enabled.is_(True))
    )).scalars().all()
    value = ExclusionSet(list(rows))
    _cache.update(at=time.monotonic(), value=value)
    return value


def invalidate_cache() -> None:
    _cache.update(at=0.0, value=None)
