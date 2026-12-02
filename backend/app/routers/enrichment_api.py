import ipaddress
import uuid

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, require_permission
from app.enrichment.geo import GeoRateLimited
from app.enrichment.service import PROVIDER, enrich_indicator, lookup_geo_many
from app.models import Enrichment, Indicator, IndicatorSource, IndicatorType, User
from app.scoring import severity_label

router = APIRouter(prefix="/api/v1", tags=["enrichment"])


@router.post("/indicators/{indicator_id}/enrich")
def enrich(
    indicator_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_permission("indicators.enrich")),
    db: Session = Depends(get_db),
):
    indicator = db.get(Indicator, indicator_id)
    if indicator is None:
        raise HTTPException(status_code=404, detail="Indicator not found")
    try:
        data = enrich_indicator(db, indicator)
    except GeoRateLimited:
        raise HTTPException(status_code=503, detail="Enrichment provider is rate-limiting us; retry shortly")
    except (httpx.HTTPError, RuntimeError):
        raise HTTPException(status_code=502, detail="Enrichment provider unavailable")
    if data is None:
        raise HTTPException(
            status_code=422,
            detail=f"Enrichment is not available for type '{indicator.type.value}' yet",
        )
    log_event(
        db,
        action="indicator.enrich",
        user=user,
        resource_type="indicator",
        resource_id=str(indicator.id),
        ip=client_ip(request),
        details={"provider": PROVIDER},
    )
    return {"indicator": indicator.value, "provider": PROVIDER, "data": data}


@router.get("/reputation/ip/{ip}")
def ip_reputation(
    ip: str,
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Not a valid IP address")
    if not addr.is_global:
        raise HTTPException(status_code=400, detail="Only public IP addresses can be analysed")
    value = str(addr)
    indicator = db.scalar(
        select(Indicator)
        .options(selectinload(Indicator.sources).joinedload(IndicatorSource.feed))
        .where(Indicator.value == value, Indicator.type == IndicatorType.ip)
    )
    try:
        geo = lookup_geo_many([value]).get(value)
    except (GeoRateLimited, httpx.HTTPError):
        geo = None
    abuse = None
    if indicator is not None:
        found = db.scalar(
            select(Enrichment).where(
                Enrichment.indicator_id == indicator.id, Enrichment.provider == "abuseipdb"
            )
        )
        abuse = found.data if found is not None else None
    known = None
    if indicator is not None:
        known = {
            "id": str(indicator.id),
            "severity_score": indicator.severity_score,
            "severity_label": severity_label(indicator.severity_score),
            "confidence": indicator.confidence,
            "status": indicator.status.value,
            "first_seen": indicator.first_seen,
            "last_seen": indicator.last_seen,
            "reports": [
                {
                    "feed": s.feed.name,
                    "confidence": s.source_confidence,
                    "malware": (s.raw or {}).get("malware"),
                    "category": (s.raw or {}).get("category"),
                }
                for s in indicator.sources
            ],
        }
    return {
        "ip": value,
        "listed_in_feeds": indicator is not None,
        "verdict": severity_label(indicator.severity_score) if indicator else "not listed",
        "note": None if indicator else "Not listed in any configured feed. This is not proof the address is safe.",
        "indicator": known,
        "geo": geo,
        "abuseipdb": abuse,
    }
