import time
from datetime import datetime, timezone

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import log_event
from app.cache import cache_get, cache_set, counter_get, counter_incr
from app.config import Settings
from app.enrichment.abuseipdb import AbuseIPDBRateLimited, check_ip
from app.enrichment.geo import is_public_ip
from app.models import Enrichment, Indicator, IndicatorStatus, IndicatorType

PROVIDER = "abuseipdb"
DAILY_BUDGET = 900
PER_RUN = 50
CACHE_TTL_SECONDS = 24 * 3600
USER_AGENT = "ThreatLens/0.5 (student CTI project)"


def _save(db: Session, pairs) -> None:
    if not pairs:
        return
    stmt = insert(Enrichment).values(
        [{"indicator_id": i, "provider": PROVIDER, "data": d} for i, d in pairs]
    )
    stmt = stmt.on_conflict_do_update(
        constraint="uq_enrichment_indicator_provider",
        set_={"data": stmt.excluded.data, "fetched_at": func.now()},
    )
    db.execute(stmt)


def enrich_abuse(db: Session, limit: int = PER_RUN) -> dict:
    key = Settings().abuseipdb_key
    if not key:
        return {"skipped": "ABUSEIPDB_KEY is not set"}
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    used_key = f"abuseipdb:used:{day}"
    remaining = DAILY_BUDGET - counter_get(used_key)
    if remaining <= 0:
        return {"skipped": "daily budget used", "budget": DAILY_BUDGET}

    done = select(Enrichment.indicator_id).where(Enrichment.provider == PROVIDER)
    rows = db.execute(
        select(Indicator.id, Indicator.value)
        .where(
            Indicator.type == IndicatorType.ip,
            Indicator.status == IndicatorStatus.active,
            Indicator.id.not_in(done),
        )
        .order_by(Indicator.severity_score.desc(), Indicator.last_seen.desc())
        .limit(min(limit, remaining))
    ).all()
    if not rows:
        return {"enriched": 0}

    pairs = []
    error = None
    with httpx.Client(timeout=20, headers={"User-Agent": USER_AGENT}) as client:
        for row in rows:
            if not is_public_ip(row.value):
                pairs.append((row.id, {"status": "fail", "message": "not a public IP address"}))
                continue
            data = cache_get(f"abuse:{row.value}")
            if data is None:
                try:
                    data = check_ip(client, row.value, key)
                except AbuseIPDBRateLimited as e:
                    error = str(e)
                    break
                except httpx.HTTPStatusError as e:
                    error = f"HTTP {e.response.status_code} from AbuseIPDB"
                    break
                except httpx.HTTPError as e:
                    error = type(e).__name__
                    break
                counter_incr(used_key, 2 * 24 * 3600)
                cache_set(f"abuse:{row.value}", data, CACHE_TTL_SECONDS)
                time.sleep(0.3)
            pairs.append((row.id, data))

    _save(db, pairs)
    db.commit()
    result = {
        "enriched": len(pairs),
        "used_today": counter_get(used_key),
        "budget": DAILY_BUDGET,
    }
    if error:
        result["error"] = error
    if pairs:
        log_event(db, action="enrichment.abuseipdb", username="system", resource_type="indicator", details=result)
    return result
