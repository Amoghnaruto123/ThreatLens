import time

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import log_event
from app.cache import cache_get, cache_set
from app.enrichment.geo import BATCH_SIZE, PAUSE_SECONDS, chunked, fetch_batch, is_public_ip
from app.models import Enrichment, Indicator, IndicatorStatus, IndicatorType

PROVIDER = "ip-api"
GEO_TTL_SECONDS = 7 * 24 * 3600
USER_AGENT = "ThreatLens/0.5 (student CTI project)"


def lookup_geo_many(ips) -> dict[str, dict]:
    results: dict[str, dict] = {}
    todo: list[str] = []
    for ip in dict.fromkeys(ips):
        if not is_public_ip(ip):
            results[ip] = {"status": "fail", "message": "not a public IP address"}
            continue
        cached = cache_get(f"geo:{ip}")
        if cached is not None:
            results[ip] = cached
        else:
            todo.append(ip)
    if todo:
        with httpx.Client(timeout=30, headers={"User-Agent": USER_AGENT}) as client:
            for index, batch in enumerate(chunked(todo, BATCH_SIZE)):
                if index:
                    time.sleep(PAUSE_SECONDS)
                fetched = fetch_batch(client, batch)
                for ip in batch:
                    if ip in fetched:
                        results[ip] = fetched[ip]
                        cache_set(f"geo:{ip}", fetched[ip], GEO_TTL_SECONDS)
    return results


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


def enrich_ips(db: Session, limit: int = 300) -> dict:
    done = select(Enrichment.indicator_id).where(Enrichment.provider == PROVIDER)
    rows = db.execute(
        select(Indicator.id, Indicator.value)
        .where(
            Indicator.type == IndicatorType.ip,
            Indicator.status == IndicatorStatus.active,
            Indicator.id.not_in(done),
        )
        .order_by(Indicator.severity_score.desc(), Indicator.last_seen.desc())
        .limit(limit)
    ).all()
    if not rows:
        return {"enriched": 0, "geolocated": 0}
    try:
        geo = lookup_geo_many([r.value for r in rows])
    except Exception as e:
        db.rollback()
        return {"enriched": 0, "error": f"{type(e).__name__}: {e}"}
    pairs = [(r.id, geo[r.value]) for r in rows if r.value in geo]
    _save(db, pairs)
    db.commit()
    result = {
        "enriched": len(pairs),
        "geolocated": sum(1 for _, d in pairs if d.get("status") == "success"),
    }
    log_event(db, action="enrichment.batch", username="system", resource_type="indicator", details=result)
    return result


def enrich_indicator(db: Session, indicator: Indicator) -> dict | None:
    if indicator.type != IndicatorType.ip:
        return None
    data = lookup_geo_many([indicator.value]).get(indicator.value)
    if data is None:
        raise RuntimeError("geolocation service returned no result")
    _save(db, [(indicator.id, data)])
    db.commit()
    return data
