import uuid
from dataclasses import asdict
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db import get_db
from app.deps import require_permission
from app.models import Enrichment, Indicator, IndicatorSource, User
from app.scoring import WEIGHTS, compute_score, latest_activity

router = APIRouter(prefix="/api/v1/indicators", tags=["indicators"])


@router.get("/{indicator_id}/score")
def explain_score(
    indicator_id: uuid.UUID,
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    ind = db.scalar(
        select(Indicator)
        .options(selectinload(Indicator.sources).joinedload(IndicatorSource.feed))
        .where(Indicator.id == indicator_id)
    )
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found")
    found = db.scalar(
        select(Enrichment).where(
            Enrichment.indicator_id == ind.id, Enrichment.provider == "abuseipdb"
        )
    )
    abuse = found.data.get("abuse_confidence") if found is not None else None
    reported = max((s.reported_at for s in ind.sources), default=None)
    effective = latest_activity(ind.last_seen, reported)
    breakdown = compute_score(
        confidence=ind.confidence,
        last_seen=effective,
        now=datetime.now(timezone.utc),
        feed_names=[s.feed.name for s in ind.sources],
        kind=ind.type,
        status=ind.status,
        abuse_score=abuse,
    )
    return {
        "indicator": ind.value,
        "stored_score": ind.severity_score,
        "effective_last_seen": effective,
        "abuseipdb_confidence": abuse,
        "computed": asdict(breakdown),
        "max_points": WEIGHTS,
    }
