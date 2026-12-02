import uuid
from dataclasses import asdict
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db import get_db
from app.deps import require_permission
from app.models import Indicator, IndicatorSource, User
from app.scoring import WEIGHTS, compute_score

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
    breakdown = compute_score(
        confidence=ind.confidence,
        last_seen=ind.last_seen,
        now=datetime.now(timezone.utc),
        feed_names=[s.feed.name for s in ind.sources],
        kind=ind.type,
        status=ind.status,
    )
    return {
        "indicator": ind.value,
        "stored_score": ind.severity_score,
        "computed": asdict(breakdown),
        "max_points": WEIGHTS,
    }
