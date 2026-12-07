import random
import sys
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.correlation import correlate
from app.db import SessionLocal
from app.models import Indicator, IndicatorStatus, IndicatorType
from app.routers.incidents_api import EventIn

BENIGN = [
    ("ip", "8.8.8.8"), ("ip", "1.1.1.1"), ("domain", "example.com"), ("domain", "wikipedia.org"),
    ("domain", "microsoft.com"), ("url", "https://www.example.com/index.html"),
]
HOSTS = [f"WS-{n:03d}" for n in range(1, 41)] + ["SRV-DC01", "SRV-FILE01", "SRV-WEB01"]
SOURCES = {"ip": "firewall", "domain": "dns", "url": "proxy", "hash_sha256": "edr"}
BAD_TYPES = [IndicatorType.ip, IndicatorType.domain, IndicatorType.url, IndicatorType.hash_sha256]


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    rng = random.Random()
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        bad = db.execute(
            select(Indicator.value, Indicator.type)
            .where(Indicator.status == IndicatorStatus.active, Indicator.type.in_(BAD_TYPES))
            .order_by(Indicator.severity_score.desc())
            .limit(30)
        ).all()
        events = []
        for _ in range(count):
            if bad and rng.random() < 0.05:
                value, kind = rng.choice(bad)
                kind = kind.value
            else:
                kind, value = rng.choice(BENIGN)
            events.append(
                EventIn(
                    occurred_at=now - timedelta(minutes=rng.randint(0, 1440)),
                    source=SOURCES[kind],
                    host=rng.choice(HOSTS),
                    observable=value,
                    observable_type=kind,
                    action=rng.choice(["allowed", "blocked"]),
                    raw={"synthetic": True},
                )
            )
        print(correlate(db, events))


if __name__ == "__main__":
    main()
