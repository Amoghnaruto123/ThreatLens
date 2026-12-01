from sqlalchemy import select
from sqlalchemy.orm import Session

from app.feeds.feodo import FeodoAdapter
from app.feeds.threatfox import ThreatFoxAdapter
from app.feeds.urlhaus import URLhausAdapter
from app.models import Feed

ADAPTERS = {cls.name: cls for cls in (FeodoAdapter, URLhausAdapter, ThreatFoxAdapter)}


def ensure_default_feeds(db: Session) -> None:
    for cls in ADAPTERS.values():
        if db.scalar(select(Feed).where(Feed.name == cls.name)) is None:
            db.add(
                Feed(
                    name=cls.name,
                    url=cls.default_url,
                    transport="http_json",
                    schedule_minutes=cls.default_schedule_minutes,
                    credentials_ref=cls.credentials_ref,
                )
            )
    db.commit()
