from typing import Literal

from elasticsearch import ApiError, NotFoundError, TransportError
from fastapi import APIRouter, Depends, HTTPException, Query

from app.deps import require_permission
from app.models import IndicatorStatus, IndicatorType, User
from app.search import EVENT_FACETS, EVENTS_INDEX, build_event_query, build_query, get_client, run_search

router = APIRouter(prefix="/api/v1", tags=["search"])


@router.get("/search")
def search(
    q: str | None = Query(None, max_length=200),
    type: IndicatorType | None = None,
    source: str | None = Query(None, max_length=100),
    band: Literal["critical", "high", "medium", "low"] | None = None,
    country: str | None = Query(None, min_length=2, max_length=2),
    status: IndicatorStatus | None = None,
    malware: str | None = Query(None, max_length=100),
    tag: str | None = Query(None, max_length=30),
    technique: str | None = Query(None, max_length=12),
    min_severity: int = Query(0, ge=0, le=100),
    sort: Literal["severity_score", "confidence", "last_seen", "first_seen"] = "severity_score",
    order: Literal["asc", "desc"] = "desc",
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0, le=9900),
    user: User = Depends(require_permission("intel.search")),
):
    query = build_query(
        q=q,
        type=type.value if type else None,
        source=source,
        band=band,
        country=country.upper() if country else None,
        status=status.value if status else None,
        malware=malware,
        tag=tag.lower() if tag else None,
        technique=technique.upper() if technique else None,
        min_severity=min_severity,
    )
    try:
        resp = run_search(get_client(), query=query, sort=sort, order=order, limit=limit, offset=offset)
    except NotFoundError:
        raise HTTPException(status_code=503, detail="Search index is not built yet; try again shortly")
    except (ApiError, TransportError):
        raise HTTPException(status_code=503, detail="Search service unavailable")
    hits = resp["hits"]
    return {
        "total": hits["total"]["value"],
        "limit": limit,
        "offset": offset,
        "items": [{"id": h["_id"], **h["_source"]} for h in hits["hits"]],
        "facets": {
            name: [{"key": b["key"], "count": b["doc_count"]} for b in agg["buckets"]]
            for name, agg in resp["aggregations"].items()
        },
    }


@router.get("/search/events")
def search_events(
    q: str | None = Query(None, max_length=200),
    source: str | None = Query(None, max_length=50),
    host: str | None = Query(None, max_length=255),
    action: Literal["allowed", "blocked", "detected"] | None = None,
    observable_type: IndicatorType | None = None,
    matched: bool | None = None,
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0, le=9900),
    user: User = Depends(require_permission("intel.search")),
):
    query = build_event_query(
        q=q,
        source=source,
        host=host,
        action=action,
        observable_type=observable_type.value if observable_type else None,
        matched=matched,
    )
    try:
        resp = get_client().search(
            index=EVENTS_INDEX,
            query=query,
            aggs=EVENT_FACETS,
            sort=[{"occurred_at": {"order": "desc"}}],
            from_=offset,
            size=limit,
            track_total_hits=True,
        )
    except NotFoundError:
        raise HTTPException(status_code=503, detail="Event index is not built yet; try again shortly")
    except (ApiError, TransportError):
        raise HTTPException(status_code=503, detail="Search service unavailable")
    hits = resp["hits"]
    return {
        "total": hits["total"]["value"],
        "limit": limit,
        "offset": offset,
        "items": [{"id": h["_id"], **h["_source"]} for h in hits["hits"]],
        "facets": {
            name: [{"key": str(b.get("key_as_string", b["key"])), "count": b["doc_count"]} for b in agg["buckets"]]
            for name, agg in resp["aggregations"].items()
        },
    }
