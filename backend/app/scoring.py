from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.audit import log_event
from app.db import SessionLocal
from app.models import Feed, Indicator, IndicatorSource, IndicatorStatus, IndicatorType

WEIGHTS = {"confidence": 40, "recency": 25, "corroboration": 15, "reputation": 10, "type": 10}

RECENCY_TIERS = [(1, 25), (7, 20), (30, 12), (90, 5)]  # (max age in days, points)
CORROBORATION_POINTS = {1: 0, 2: 10}  # 3 or more distinct feeds = 15
CORROBORATION_MAX = 15

TYPE_POINTS = {
    IndicatorType.hash_sha256: 10,
    IndicatorType.hash_sha1: 9,
    IndicatorType.hash_md5: 9,
    IndicatorType.url: 8,
    IndicatorType.ip: 7,
    IndicatorType.domain: 7,
    IndicatorType.cve: 6,
    IndicatorType.email: 5,
}

FEED_REPUTATION = {"Feodo Tracker": 10, "URLhaus": 8, "ThreatFox": 7}
DEFAULT_FEED_REPUTATION = 5
EXPIRED_CAP = 25


@dataclass
class ScoreBreakdown:
    confidence: int
    recency: int
    corroboration: int
    reputation: int
    type: int
    total: int
    label: str
    adjustment: str | None = None


def severity_label(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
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


def compute_score(*, confidence, last_seen, now, feed_names, kind, status) -> ScoreBreakdown:
    names = set(feed_names)
    age = max(timedelta(0), now - last_seen)
    parts = {
        "confidence": confidence_points(confidence),
        "recency": recency_points(age),
        "corroboration": corroboration_points(len(names)),
        "reputation": reputation_points(names),
        "type": TYPE_POINTS.get(kind, 5),
    }
    total = sum(parts.values())
    adjustment = None
    if status == IndicatorStatus.whitelisted:
        total, adjustment = 0, "whitelisted: score forced to 0"
    elif status == IndicatorStatus.expired and total > EXPIRED_CAP:
        total, adjustment = EXPIRED_CAP, f"expired: score capped at {EXPIRED_CAP}"
    return ScoreBreakdown(**parts, total=total, label=severity_label(total), adjustment=adjustment)


def rescore_all(db: Session) -> dict:
    now = datetime.now(timezone.utc)
    names_sq = (
        select(
            IndicatorSource.indicator_id.label("iid"),
            func.array_agg(Feed.name).label("names"),
        )
        .join(Feed, Feed.id == IndicatorSource.feed_id)
        .group_by(IndicatorSource.indicator_id)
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
            names_sq.c.names,
        ).outerjoin(names_sq, names_sq.c.iid == Indicator.id)
    ).all()

    changes = []
    for r in rows:
        score = compute_score(
            confidence=r.confidence,
            last_seen=r.last_seen,
            now=now,
            feed_names=r.names or [],
            kind=r.type,
            status=r.status,
        ).total
        if score != r.severity_score:
            changes.append({"id": r.id, "severity_score": score})

    for start in range(0, len(changes), 1000):
        db.execute(update(Indicator), changes[start : start + 1000])
    db.commit()

    result = {"checked": len(rows), "changed": len(changes)}
    if changes:
        log_event(db, action="scoring.rescore", username="system", resource_type="indicator", details=result)
    return result


def main() -> None:
    with SessionLocal() as db:
        print(rescore_all(db))


if __name__ == "__main__":
    main()
