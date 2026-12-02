import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.db import get_db
from app.deps import require_permission
from app.models import (
    Feed,
    Indicator,
    IndicatorSource,
    IndicatorStatus,
    IndicatorType,
    User,
)
from app.schemas_intel import IndicatorDetail, IndicatorOut, IndicatorPage, SourceOut

router = APIRouter(prefix="/api/v1/indicators", tags=["indicators"])

SORT_COLUMNS = {
    "severity_score": Indicator.severity_score,
    "confidence": Indicator.confidence,
    "last_seen": Indicator.last_seen,
    "first_seen": Indicator.first_seen,
}


@router.get("", response_model=IndicatorPage)
def list_indicators(
    type: IndicatorType | None = None,
    status: IndicatorStatus | None = None,
    min_severity: int = Query(0, ge=0, le=100),
    min_confidence: int = Query(0, ge=0, le=100),
    q: str | None = Query(None, max_length=200),
    source: str | None = Query(None, max_length=100),
    sort: Literal["severity_score", "confidence", "last_seen", "first_seen"] = "severity_score",
    order: Literal["asc", "desc"] = "desc",
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    filters = []
    if type is not None:
        filters.append(Indicator.type == type)
    if status is not None:
        filters.append(Indicator.status == status)
    if min_severity:
        filters.append(Indicator.severity_score >= min_severity)
    if min_confidence:
        filters.append(Indicator.confidence >= min_confidence)
    if q:
        filters.append(Indicator.value.icontains(q, autoescape=True))
    if source:
        filters.append(
            Indicator.id.in_(
                select(IndicatorSource.indicator_id)
                .join(Feed, Feed.id == IndicatorSource.feed_id)
                .where(Feed.name == source)
            )
        )

    total = db.scalar(select(func.count()).select_from(Indicator).where(*filters)) or 0
    column = SORT_COLUMNS[sort]
    ordering = column.desc() if order == "desc" else column.asc()
    rows = db.scalars(
        select(Indicator)
        .where(*filters)
        .order_by(ordering, Indicator.last_seen.desc(), Indicator.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return IndicatorPage(
        items=[IndicatorOut.model_validate(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{indicator_id}", response_model=IndicatorDetail)
def get_indicator(
    indicator_id: uuid.UUID,
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    indicator = db.scalar(
        select(Indicator)
        .options(selectinload(Indicator.sources).joinedload(IndicatorSource.feed))
        .where(Indicator.id == indicator_id)
    )
    if indicator is None:
        raise HTTPException(status_code=404, detail="Indicator not found")
    base = IndicatorOut.model_validate(indicator).model_dump()
    sources = [
        SourceOut(
            feed=s.feed.name,
            source_confidence=s.source_confidence,
            reported_at=s.reported_at,
            raw=s.raw,
        )
        for s in indicator.sources
    ]
    return IndicatorDetail(**base, sources=sources)
