from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.audit import log_event
from app.db import SessionLocal
from app.realtime import publish
from app.models import Enrichment, Feed, Indicator, IndicatorSource, IndicatorStatus, IndicatorType

WEIGHTS = {
    "confidence": 30,
    "recency": 20,
    "corroboration": 15,
    "reputation": 10,
    "type": 5,
    "enrichment": 20,
}
BASE_MAX = 80  # points available when no enrichment exists (everything except enrichment)

RECENCY_TIERS = [(1, 20), (7, 16), (30, 10), (90, 4)]  # (max age in days, points)
CORROBORATION_POINTS = {1: 0, 2: 10}  # 3 or more distinct feeds = 15
CORROBORATION_MAX = 15

TYPE_POINTS = {
    IndicatorType.hash_sha256: 5,
    IndicatorType.hash_sha1: 5,
    IndicatorType.hash_md5: 5,
    IndicatorType.url: 4,
    IndicatorType.ip: 3,
    IndicatorType.domain: 3,
    IndicatorType.cve: 3,
    IndicatorType.email: 2,
}

FEED_REPUTATION = {
    "Feodo Tracker": 10,
    "CISA KEV": 10,
    "URLhaus": 8,
    "MalwareBazaar": 8,
    "ThreatFox": 7,
    "OpenPhish": 7,
}
DEFAULT_FEED_REPUTATION = 5
EXPIRED_CAP = 25


@dataclass
class ScoreBreakdown:
    confidence: int
    recency: int
    corroboration: int
    reputation: int
    type: int
    enrichment: int | None
    total: int
    label: str
    adjustment: str | None = None


def severity_label(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 60:
        return "medium"
    return "low"


def confidence_points(confidence: int) -> int:
    confidence = max(0, min(100, int(confidence)))
    return (confidence * WEIGHTS["confidence"] + 50) // 100


def recency_points(age: timedelta) -> int:
    for days, points in RECENCY_TIERS:
        if age <= timedelta(days=days):
            return points
    return 0


def corroboration_points(feed_count: int) -> int:
    if feed_count >= 3:
        return CORROBORATION_MAX
    return CORROBORATION_POINTS.get(feed_count, 0)


def reputation_points(feed_names) -> int:
    names = list(feed_names)
    if not names:
        return 0
    return max(FEED_REPUTATION.get(n, DEFAULT_FEED_REPUTATION) for n in names)


def enrichment_points(abuse_score: int) -> int:
    abuse_score = max(0, min(100, int(abuse_score)))
    return (abuse_score * WEIGHTS["enrichment"] + 50) // 100


def latest_activity(last_seen: datetime, reported_at: datetime | None) -> datetime:
    """Most recent sign of life: the feed's own date or the last time any feed re-reported it."""
    if reported_at is None:
        return last_seen
    return max(last_seen, reported_at)


def compute_score(
    *, confidence, last_seen, now, feed_names, kind, status, abuse_score=None
) -> ScoreBreakdown:
    names = set(feed_names)
    age = max(timedelta(0), now - last_seen)
    parts = {
        "confidence": confidence_points(confidence),
        "recency": recency_points(age),
        "corroboration": corroboration_points(len(names)),
        "reputation": reputation_points(names),
        "type": TYPE_POINTS.get(kind, 2),
    }
    enrichment = None if abuse_score is None else enrichment_points(abuse_score)
    raw = sum(parts.values()) + (enrichment or 0)
    if enrichment is None:
        total = (raw * 100 + BASE_MAX // 2) // BASE_MAX
    else:
        total = raw
    total = min(100, total)

    adjustment = None
    if status == IndicatorStatus.whitelisted:
        total, adjustment = 0, "whitelisted: score forced to 0"
    elif status == IndicatorStatus.expired and total > EXPIRED_CAP:
        total, adjustment = EXPIRED_CAP, f"expired: score capped at {EXPIRED_CAP}"
    return ScoreBreakdown(
        **parts,
        enrichment=enrichment,
        total=total,
        label=severity_label(total),
        adjustment=adjustment,
    )


def rescore_all(db: Session) -> dict:
    now = datetime.now(timezone.utc)
    activity_sq = (
        select(
            IndicatorSource.indicator_id.label("iid"),
            func.array_agg(Feed.name).label("names"),
            func.max(IndicatorSource.reported_at).label("reported"),
        )
        .join(Feed, Feed.id == IndicatorSource.feed_id)
        .group_by(IndicatorSource.indicator_id)
        .subquery()
    )
    abuse_sq = (
        select(
            Enrichment.indicator_id.label("eid"),
            Enrichment.data["abuse_confidence"].as_integer().label("abuse"),
        )
        .where(Enrichment.provider == "abuseipdb")
        .subquery()
    )
    rows = db.execute(
        select(
            Indicator.id,
            Indicator.confidence,
            Indicator.last_seen,
            Indicator.type,
            Indicator.status,
            Indicator.severity_score,
            activity_sq.c.names,
            activity_sq.c.reported,
            abuse_sq.c.abuse,
        )
        .outerjoin(activity_sq, activity_sq.c.iid == Indicator.id)
        .outerjoin(abuse_sq, abuse_sq.c.eid == Indicator.id)
    ).all()

    changes = []
    crossed = []
    for r in rows:
        score = compute_score(
            confidence=r.confidence,
            last_seen=latest_activity(r.last_seen, r.reported),
            now=now,
            feed_names=r.names or [],
            kind=r.type,
            status=r.status,
            abuse_score=r.abuse,
        ).total
        if score != r.severity_score:
            changes.append({"id": r.id, "severity_score": score})
            if score >= 80 > r.severity_score:
                crossed.append({"type": "indicator.critical", "id": str(r.id),
                                "indicator_type": r.type.value, "severity_score": score})

    for start in range(0, len(changes), 1000):
        db.execute(update(Indicator), changes[start : start + 1000])
    db.commit()

    for item in crossed[:50]:
        publish("indicators.high_severity", item)
    result = {"checked": len(rows), "changed": len(changes)}
    if changes:
        log_event(db, action="scoring.rescore", username="system", resource_type="indicator", details=result)
    return result


def main() -> None:
    with SessionLocal() as db:
        print(rescore_all(db))


if __name__ == "__main__":
    main()
