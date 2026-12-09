from datetime import datetime, timedelta, timezone

from elasticsearch import ApiError, TransportError
from fastapi import APIRouter, Depends
from sqlalchemy import case, func, literal_column, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_permission
from app.models import (
    Alert,
    AlertStatus,
    Enrichment,
    Feed,
    Incident,
    IncidentStatus,
    Indicator,
    IndicatorStatus,
    SecurityEvent,
    User,
)
from app.models import IndicatorSource
from app.search import INDEX, get_client

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])

OPEN_ALERTS = (AlertStatus.new, AlertStatus.acknowledged, AlertStatus.in_progress)
TREND_DAYS = 14
MAP_POINT_LIMIT = 2000


def risk_score(max_sighted: int, open_critical_alerts: int, open_incidents: int) -> dict:
    """Documented headline risk: exposure 50%, alert pressure 30%, incident load 20%."""
    parts = {
        "exposure": round(0.5 * max(0, min(100, max_sighted))),
        "alert_pressure": round(0.3 * min(100, 10 * max(0, open_critical_alerts))),
        "incident_load": round(0.2 * min(100, 25 * max(0, open_incidents))),
    }
    return {"score": min(100, sum(parts.values())), "parts": parts}


def _by_first_column(rows) -> dict:
    return {r[0]: r[1] for r in rows}


@router.get("/summary")
def summary(
    user: User = Depends(require_permission("dashboards.view")),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)
    start = (now - timedelta(days=TREND_DAYS - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    group_first = literal_column("1")

    band = case(
        (Indicator.severity_score >= 80, "critical"),
        (Indicator.severity_score >= 70, "high"),
        (Indicator.severity_score >= 60, "medium"),
        else_="low",
    )
    bands = _by_first_column(
        db.execute(
            select(band, func.count()).where(Indicator.status == IndicatorStatus.active).group_by(group_first)
        ).all()
    )

    def daily(column):
        day = func.date_trunc("day", column)
        rows = db.execute(select(day, func.count()).where(column >= start).group_by(group_first)).all()
        return {r[0].date().isoformat(): r[1] for r in rows}

    new_indicators = daily(Indicator.created_at)
    new_alerts = daily(Alert.created_at)
    trend = []
    for i in range(TREND_DAYS):
        d = (start + timedelta(days=i)).date().isoformat()
        trend.append({"day": d, "indicators": new_indicators.get(d, 0), "alerts": new_alerts.get(d, 0)})

    open_alerts = _by_first_column(
        db.execute(
            select(Alert.severity_label, func.count())
            .where(Alert.status.in_(OPEN_ALERTS))
            .group_by(Alert.severity_label)
        ).all()
    )
    incidents = {
        status.value: count
        for status, count in db.execute(select(Incident.status, func.count()).group_by(Incident.status)).all()
    }
    open_incidents = sum(v for k, v in incidents.items() if k != IncidentStatus.closed.value)

    sighted = SecurityEvent.matched_indicator_id.is_not(None)
    recent = SecurityEvent.occurred_at >= week_ago
    sightings = db.scalar(select(func.count()).select_from(SecurityEvent).where(sighted, recent)) or 0
    hosts = db.scalar(select(func.count(func.distinct(SecurityEvent.host))).where(sighted, recent)) or 0
    top_hosts = [
        {"host": h, "sightings": c}
        for h, c in db.execute(
            select(SecurityEvent.host, func.count())
            .where(sighted, recent)
            .group_by(SecurityEvent.host)
            .order_by(func.count().desc())
            .limit(5)
        ).all()
    ]
    max_sighted = db.scalar(
        select(func.max(Indicator.severity_score))
        .join(SecurityEvent, SecurityEvent.matched_indicator_id == Indicator.id)
        .where(recent)
    ) or 0

    feeds = [
        {
            "name": f.name,
            "last_polled_at": f.last_polled_at,
            "last_status": f.last_status,
            "ok": bool(f.last_status and f.last_status.startswith("ok")),
        }
        for f in db.scalars(select(Feed).order_by(Feed.id)).all()
    ]

    active_sources = (
        select(IndicatorSource.indicator_id)
        .join(Indicator, Indicator.id == IndicatorSource.indicator_id)
        .where(Indicator.status == IndicatorStatus.active)
    )
    per_indicator = func.count(func.distinct(IndicatorSource.indicator_id))
    by_source = [
        {"name": name, "count": count}
        for name, count in db.execute(
            select(Feed.name, per_indicator)
            .join(IndicatorSource, IndicatorSource.feed_id == Feed.id)
            .where(IndicatorSource.indicator_id.in_(active_sources))
            .group_by(Feed.name)
            .order_by(per_indicator.desc())
        ).all()
    ]
    category = IndicatorSource.raw["category"].as_string()
    by_category = [
        {"name": name, "count": count}
        for name, count in db.execute(
            select(category, per_indicator)
            .where(IndicatorSource.indicator_id.in_(active_sources), category.is_not(None))
            .group_by(literal_column("1"))
            .order_by(per_indicator.desc())
            .limit(8)
        ).all()
    ]

    top_malware: list = []
    search_ok = True
    try:
        resp = get_client().search(
            index=INDEX, size=0, aggs={"malware": {"terms": {"field": "malware", "size": 9}}}
        )
        top_malware = [
            {"name": b["key"], "count": b["doc_count"]}
            for b in resp["aggregations"]["malware"]["buckets"]
            if b["key"].casefold() != "unknown malware"
        ][:8]
    except (ApiError, TransportError):
        search_ok = False

    return {
        "generated_at": now,
        "risk": risk_score(max_sighted, open_alerts.get("critical", 0), open_incidents),
        "indicators": {
            "active": sum(bands.values()),
            "bands": {k: bands.get(k, 0) for k in ("critical", "high", "medium", "low")},
        },
        "trend": trend,
        "open_alerts": {k: open_alerts.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "incidents": {"open": open_incidents, "by_status": incidents},
        "sightings": {"last_7_days": sightings, "hosts": hosts, "top_hosts": top_hosts, "max_score": max_sighted},
        "top_malware": top_malware,
        "by_source": by_source,
        "by_category": by_category,
        "feeds": feeds,
        "search_available": search_ok,
    }


@router.get("/map")
def threat_map(
    user: User = Depends(require_permission("dashboards.view")),
    db: Session = Depends(get_db),
):
    lat = func.round(Enrichment.data["lat"].as_float())
    lon = func.round(Enrichment.data["lon"].as_float())
    rows = db.execute(
        select(lat, lon, func.count(), func.max(Indicator.severity_score))
        .join(Indicator, Indicator.id == Enrichment.indicator_id)
        .where(
            Enrichment.provider == "ip-api",
            Enrichment.data["status"].as_string() == "success",
            Indicator.status == IndicatorStatus.active,
        )
        .group_by(literal_column("1"), literal_column("2"))
        .order_by(func.count().desc())
        .limit(MAP_POINT_LIMIT)
    ).all()
    points = [
        {"lat": float(r[0]), "lon": float(r[1]), "count": r[2], "max_score": r[3]}
        for r in rows
        if r[0] is not None and r[1] is not None
    ]
    return {"points": points, "total_ips": sum(p["count"] for p in points)}
