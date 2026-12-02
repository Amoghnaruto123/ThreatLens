import sys

from app.db import SessionLocal
from app.enrichment.abuse_service import PER_RUN, enrich_abuse


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else PER_RUN
    with SessionLocal() as db:
        print(enrich_abuse(db, limit=limit))


if __name__ == "__main__":
    main()
