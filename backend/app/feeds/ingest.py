import uuid
from datetime import datetime, timezone

import httpx
from sqlalchemy import func, literal_column
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import log_event
from app.feeds.base import FeedConfigError
from app.feeds.registry import ADAPTERS
from app.models import TLP, Feed, Indicator, IndicatorSource, IndicatorStatus

BATCH = 500
USER_AGENT = "ThreatLens/0.2 (student CTI project)"


def _dedupe(items):
    merged = {}
    for item in items:
        key = (item.value, item.type)
        current = merged.get(key)
        if current is None:
            merged[key] = item
        else:
            current.confidence = max(current.confidence, item.confidence)
            current.first_seen = min(current.first_seen, item.first_seen)
            current.last_seen = max(current.last_seen, item.last_seen)
    return list(merged.values())


def _upsert_batch(db: Session, feed: Feed, batch) -> tuple[int, int]:
    rows = [
        {
            "id": uuid.uuid4(),
            "value": i.value,
            "type": i.type,
            "confidence": i.confidence,
            "severity_score": 0,
            "tlp": TLP.clear,
            "status": IndicatorStatus.active,
            "first_seen": i.first_seen,
            "last_seen": i.last_seen,
        }
        for i in batch
    ]
    stmt = insert(Indicator).values(rows)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_indicator_value_type",
        set_={
            "confidence": func.greatest(Indicator.confidence, stmt.excluded.confidence),
            "first_seen": func.least(Indicator.first_seen, stmt.excluded.first_seen),
            "last_seen": func.greatest(Indicator.last_seen, stmt.excluded.last_seen),
            "updated_at": func.now(),
        },
    ).returning(
        Indicator.id,
        Indicator.value,
        Indicator.type,
        literal_column("(xmax = 0)").label("inserted"),
    )
    result = db.execute(stmt).all()
    by_key = {(r.value, r.type): r for r in result}

    now = datetime.now(timezone.utc)
    source_rows = []
    for item in batch:
        r = by_key[(item.value, item.type)]
        source_rows.append(
            {
                "indicator_id": r.id,
                "feed_id": feed.id,
                "source_confidence": item.confidence,
                "reported_at": now,
                "raw": item.raw,
            }
        )
    src = insert(IndicatorSource).values(source_rows)
    src = src.on_conflict_do_update(
        constraint="uq_source_indicator_feed",
        set_={
            "source_confidence": src.excluded.source_confidence,
            "reported_at": src.excluded.reported_at,
            "raw": src.excluded.raw,
        },
    )
    db.execute(src)

    new = sum(1 for r in result if r.inserted)
    return new, len(result) - new


def _finish(db: Session, feed: Feed, outcome: str, message: str, stats: dict) -> dict:
    feed.last_polled_at = datetime.now(timezone.utc)
    feed.last_status = message[:200]
    db.commit()
    log_event(
        db,
        action="feed.poll",
        username="system",
        resource_type="feed",
        resource_id=str(feed.id),
        outcome=outcome,
        details={"feed": feed.name, "message": message[:200], **stats},
    )
    return {"feed": feed.name, "outcome": outcome, "message": message, **stats}


def ingest_feed(db: Session, feed: Feed) -> dict:
    adapter_cls = ADAPTERS.get(feed.name)
    if adapter_cls is None:
        return _finish(db, feed, "failure", "no adapter registered for this feed", {})
    try:
        with httpx.Client(
            timeout=60, follow_redirects=True, headers={"User-Agent": USER_AGENT}
        ) as client:
            items = adapter_cls().fetch(client, feed.url)
        values = _dedupe(items)
        new = updated = 0
        for start in range(0, len(values), BATCH):
            n, u = _upsert_batch(db, feed, values[start : start + BATCH])
            new += n
            updated += u
        db.commit()
        stats = {"fetched": len(items), "unique": len(values), "new": new, "updated": updated}
        return _finish(db, feed, "success", f"ok: {new} new, {updated} updated", stats)
    except FeedConfigError as e:
        db.rollback()
        return _finish(db, feed, "skipped", str(e), {})
    except Exception as e:
        db.rollback()
        return _finish(db, feed, "failure", f"{type(e).__name__}: {e}", {})
