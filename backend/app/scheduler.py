import logging
from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import select

from app.alerts import evaluate_rules
from app.config import Settings
from app.db import SessionLocal
from app.feeds.ingest import ingest_feed
from app.feeds.registry import ensure_default_feeds
from app.models import Feed
from app.enrichment.abuse_service import enrich_abuse
from app.enrichment.domain_service import enrich_domains
from app.enrichment.service import enrich_ips
from app.realtime import publish
from app.scoring import rescore_all
from app.search import reindex_all

log = logging.getLogger("threatlens.scheduler")
_scheduler: BackgroundScheduler | None = None


def poll_due_feeds() -> None:
    now = datetime.now(timezone.utc)
    polled = False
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
            polled = True
            log.warning("scheduled feed poll: %s", result)
            publish("system.health", {"type": "feed.poll", "feed": result.get("feed"),
                                      "outcome": result.get("outcome"), "message": result.get("message")})
        if polled:
            log.warning("rescore after poll: %s", rescore_all(db))


def rescore_job() -> None:
    with SessionLocal() as db:
        log.warning("periodic rescore: %s", rescore_all(db))


def enrich_job() -> None:
    with SessionLocal() as db:
        log.warning("enrichment run: %s", enrich_ips(db, limit=300))
        abuse = enrich_abuse(db)
        log.warning("abuseipdb run: %s", abuse)
        log.warning("domain run: %s", enrich_domains(db))
        if abuse.get("enriched"):
            log.warning("rescore after enrichment: %s", rescore_all(db))


def reindex_job() -> None:
    with SessionLocal() as db:
        log.warning("search reindex: %s", reindex_all(db))


def alert_job() -> None:
    with SessionLocal() as db:
        result = evaluate_rules(db)
        if result.get("created"):
            log.warning("alert rules: %s", result)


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
    _scheduler.add_job(
        rescore_job,
        "interval",
        minutes=30,
        id="rescore",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc) + timedelta(seconds=45),
    )
    _scheduler.add_job(
        enrich_job,
        "interval",
        minutes=10,
        id="enrich",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc) + timedelta(seconds=90),
    )
    _scheduler.add_job(
        reindex_job,
        "interval",
        minutes=10,
        id="reindex",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc) + timedelta(seconds=120),
    )
    _scheduler.add_job(
        alert_job,
        "interval",
        minutes=2,
        id="alerts",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc) + timedelta(seconds=60),
    )
    _scheduler.start()


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        _scheduler.shutdown(wait=False)
        _scheduler = None
