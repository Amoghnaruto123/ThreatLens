import logging
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import select

from app.config import Settings
from app.db import SessionLocal
from app.feeds.ingest import ingest_feed
from app.feeds.registry import ensure_default_feeds
from app.models import Feed

log = logging.getLogger("threatlens.scheduler")
_scheduler: BackgroundScheduler | None = None


def poll_due_feeds() -> None:
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        ensure_default_feeds(db)
        feeds = db.scalars(
            select(Feed).where(Feed.enabled.is_(True)).order_by(Feed.id)
        ).all()
        for feed in feeds:
            due = feed.last_polled_at is None or (
                feed.last_polled_at + timedelta(minutes=feed.schedule_minutes) <= now
            )
            if not due:
                continue
            result = ingest_feed(db, feed)
            log.warning("scheduled feed poll: %s", result)


def start_scheduler() -> None:
    global _scheduler
    if _scheduler is not None or not Settings().scheduler_enabled:
        return
    _scheduler = BackgroundScheduler(timezone="UTC")
    _scheduler.add_job(
        poll_due_feeds,
        "interval",
        minutes=1,
        id="poll_due_feeds",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc) + timedelta(seconds=15),
    )
    _scheduler.start()


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        _scheduler.shutdown(wait=False)
        _scheduler = None
