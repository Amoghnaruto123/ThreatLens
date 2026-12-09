from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import require_permission
from app.enrichment.domain_service import USER_AGENT, analyse_domain, cached_rdap, clean_domain
from app.enrichment.rdap import RdapRateLimited
from app.models import User

router = APIRouter(prefix="/api/v1", tags=["enrichment"])


@router.get("/domains/{domain}/analysis")
def domain_analysis(
    domain: str,
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    clean = clean_domain(domain)
    if clean is None:
        raise HTTPException(status_code=400, detail="Not a valid domain name")
    try:
        with httpx.Client(timeout=20, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
            registration, _ = cached_rdap(client, clean)
    except (RdapRateLimited, httpx.HTTPError):
        registration = {"status": "unavailable"}
    return analyse_domain(db, clean, registration, datetime.now(timezone.utc))
