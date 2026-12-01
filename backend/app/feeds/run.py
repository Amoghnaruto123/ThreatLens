import sys

from sqlalchemy import select

from app.db import SessionLocal
from app.feeds.ingest import ingest_feed
from app.feeds.registry import ensure_default_feeds
from app.models import Feed


def main() -> None:
    wanted = [w.lower() for w in sys.argv[1:]]
    with SessionLocal() as db:
        ensure_default_feeds(db)
        feeds = db.scalars(select(Feed).where(Feed.enabled.is_(True)).order_by(Feed.id)).all()
        for feed in feeds:
            if wanted and not any(w in feed.name.lower() for w in wanted):
                continue
            result = ingest_feed(db, feed)
            print(result)


if __name__ == "__main__":
    main()
