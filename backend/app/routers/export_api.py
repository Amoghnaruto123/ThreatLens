import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, require_permission
from app.exporters import to_csv, to_stix_bundle
from app.models import TLP, Feed, Indicator, IndicatorSource, IndicatorStatus, IndicatorType, User
from app.permissions import has_permission

router = APIRouter(prefix="/api/v1/export", tags=["export"])


def _rows(db: Session, *, min_severity, type, source, include_red, limit):
    feeds = (
        select(
            IndicatorSource.indicator_id.label("iid"),
            func.array_agg(distinct(Feed.name)).label("feeds"),
        )
        .join(Feed, Feed.id == IndicatorSource.feed_id)
        .group_by(IndicatorSource.indicator_id)
        .subquery()
    )
    q = (
        select(Indicator, feeds.c.feeds)
        .outerjoin(feeds, feeds.c.iid == Indicator.id)
        .where(Indicator.status == IndicatorStatus.active, Indicator.severity_score >= min_severity)
    )
    if type is not None:
        q = q.where(Indicator.type == type)
    if source:
        q = q.where(
            Indicator.id.in_(
                select(IndicatorSource.indicator_id)
                .join(Feed, Feed.id == IndicatorSource.feed_id)
                .where(Feed.name == source)
            )
        )
    if not include_red:
        q = q.where(Indicator.tlp != TLP.red)
    q = q.order_by(Indicator.severity_score.desc(), Indicator.last_seen.desc()).limit(limit)
    return [(r[0], r[1]) for r in db.execute(q).all()]


def _export(fmt: str, request: Request, user: User, db: Session, **filters):
    if filters["include_red"] and not has_permission(user.role.name, "users.manage"):
        raise HTTPException(status_code=403, detail="Only administrators may export TLP:RED intelligence")
    rows = _rows(db, **filters)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    log_event(
        db,
        action=f"export.{fmt}",
        user=user,
        resource_type="indicator",
        ip=client_ip(request),
        details={
            "rows": len(rows),
            "min_severity": filters["min_severity"],
            "type": filters["type"].value if filters["type"] else None,
            "source": filters["source"],
            "include_red": filters["include_red"],
        },
    )
    if fmt == "stix":
        return Response(
            content=json.dumps(to_stix_bundle(rows)),
            media_type="application/stix+json;version=2.1",
            headers={"Content-Disposition": f'attachment; filename="threatlens-{stamp}.stix.json"'},
        )
    return Response(
        content=to_csv(rows),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="threatlens-{stamp}.csv"'},
    )


@router.get("/stix")
def export_stix(
    request: Request,
    min_severity: int = Query(70, ge=0, le=100),
    type: IndicatorType | None = None,
    source: str | None = Query(None, max_length=100),
    include_red: bool = False,
    limit: int = Query(1000, ge=1, le=10000),
    user: User = Depends(require_permission("hunts.export")),
    db: Session = Depends(get_db),
):
    return _export("stix", request, user, db, min_severity=min_severity, type=type,
                   source=source, include_red=include_red, limit=limit)


@router.get("/csv")
def export_csv(
    request: Request,
    min_severity: int = Query(70, ge=0, le=100),
    type: IndicatorType | None = None,
    source: str | None = Query(None, max_length=100),
    include_red: bool = False,
    limit: int = Query(1000, ge=1, le=10000),
    user: User = Depends(require_permission("hunts.export")),
    db: Session = Depends(get_db),
):
    return _export("csv", request, user, db, min_severity=min_severity, type=type,
                   source=source, include_red=include_red, limit=limit)
