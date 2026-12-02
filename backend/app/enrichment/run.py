import sys

from app.db import SessionLocal
from app.enrichment.service import enrich_ips


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    with SessionLocal() as db:
        print(enrich_ips(db, limit=limit))


if __name__ == "__main__":
    main()
