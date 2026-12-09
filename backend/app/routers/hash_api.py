import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cache import cache_get, cache_set
from app.db import get_db
from app.deps import require_permission
from app.enrichment.malwarebazaar_lookup import MalwareBazaarError, hash_kind, lookup
from app.feeds.base import FeedConfigError, require_abusech_key
from app.models import Feed, Indicator, IndicatorSource, User
from app.scoring import severity_label

router = APIRouter(prefix="/api/v1", tags=["enrichment"])
CACHE_TTL_SECONDS = 24 * 3600
USER_AGENT = "ThreatLens/0.6 (student CTI project)"


@router.get("/hash/{value}")
def hash_lookup(
    value: str,
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    kind = hash_kind(value)
    if kind is None:
        raise HTTPException(status_code=400, detail="Not an MD5, SHA-1 or SHA-256 hash")
    value = value.strip().lower()

    local = None
    ind = db.scalar(select(Indicator).where(Indicator.value == value, Indicator.type == kind))
    if ind is not None:
        feeds = db.scalars(
            select(Feed.name)
            .join(IndicatorSource, IndicatorSource.feed_id == Feed.id)
            .where(IndicatorSource.indicator_id == ind.id)
        ).all()
        local = {
            "id": str(ind.id),
            "severity_score": ind.severity_score,
            "severity_label": severity_label(ind.severity_score),
            "confidence": ind.confidence,
            "status": ind.status.value,
            "sources": sorted(feeds),
        }

    error = None
    result = cache_get(f"mb:{value}")
    if result is None:
        try:
            key = require_abusech_key()
            with httpx.Client(timeout=20, headers={"User-Agent": USER_AGENT}) as client:
                result = lookup(client, value, key)
            cache_set(f"mb:{value}", result, CACHE_TTL_SECONDS)
        except FeedConfigError:
            error = "ABUSECH_AUTH_KEY is not configured"
        except (httpx.HTTPError, MalwareBazaarError) as e:
            error = f"MalwareBazaar lookup failed ({type(e).__name__})"

    return {"hash": value, "type": kind.value, "known_locally": local, "malwarebazaar": result, "error": error}
