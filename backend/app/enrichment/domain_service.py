"""FR-11: malicious, newly registered and known-phishing domain analysis and flagging."""
import ipaddress
import re
import time
from datetime import datetime, timezone

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import log_event
from app.cache import cache_get, cache_set
from app.enrichment.rdap import RdapRateLimited, age_days, lookup
from app.models import (
    Enrichment,
    Feed,
    Indicator,
    IndicatorSource,
    IndicatorStatus,
    IndicatorTag,
    IndicatorType,
    Tag,
)
from app.scoring import severity_label

PROVIDER = "rdap"
PER_RUN = 25
NEW_DOMAIN_DAYS = 30
ESTABLISHED_DAYS = 365
USER_AGENT = "ThreatLens/0.6 (student CTI project)"
LEVEL = {"suspicious": 1, "malicious": 2}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def clean_domain(value: str) -> str | None:
    v = value.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(v)
        return None
    except ValueError:
        pass
    return v if DOMAIN_RE.match(v) and not v.split(".")[-1].isdigit() else None


# Free hosting and dynamic-DNS platforms where anyone can create a subdomain in minutes. For a site on one
# of these, the platform's own registration date says nothing about the site, so it is not used as evidence.
SHARED_HOSTING = {
    "pages.dev", "workers.dev", "r2.dev", "github.io", "gitlab.io", "netlify.app", "vercel.app", "web.app",
    "firebaseapp.com", "appspot.com", "herokuapp.com", "glitch.me", "blogspot.com", "wixsite.com",
    "weebly.com", "webflow.io", "framer.app", "godaddysites.com", "square.site", "000webhostapp.com",
    "azurewebsites.net", "onrender.com", "replit.app", "surge.sh", "fly.dev", "myshopify.com",
    "ngrok-free.app", "ngrok.io", "trycloudflare.com", "duckdns.org", "ddns.net", "no-ip.org",
}


def shared_platform(domain: str) -> str | None:
    for suffix in SHARED_HOSTING:
        if domain.endswith("." + suffix):
            return suffix
    return None


def assess(*, indicator_score, parent, phishing_urls, malware_urls, age, platform=None) -> dict:
    reasons = []
    if platform:
        age = None  # the platform's registration date says nothing about a site a user created on it
    if indicator_score is not None:
        level = "malicious" if indicator_score >= 60 else "suspicious"
        reasons.append((level, f"Listed as a domain indicator with severity {indicator_score} ({severity_label(indicator_score)})"))
    if parent:
        reasons.append(("suspicious", f"Parent domain {parent['value']} is listed (severity {parent['score']})"))
    established = age is not None and age >= ESTABLISHED_DAYS
    caveat = "; the domain is over a year old, so it may be a compromised or shared legitimate site" if established else ""
    if phishing_urls:
        reasons.append(("suspicious" if established else "malicious", f"Hosts {phishing_urls} phishing URL(s) reported by OpenPhish{caveat}"))
    if malware_urls:
        reasons.append(("suspicious" if established else "malicious", f"Hosts {malware_urls} malware URL(s) reported by threat feeds{caveat}"))
    if age is not None and age < NEW_DOMAIN_DAYS:
        reasons.append(("suspicious", f"Newly registered: {age} day(s) ago"))
    verdict = max(reasons, key=lambda r: LEVEL[r[0]])[0] if reasons else "no known threat"
    return {
        "verdict": verdict,
        "reasons": [{"level": level, "text": text} for level, text in reasons],
        "newly_registered": age is not None and age < NEW_DOMAIN_DAYS,
        "known_phishing": phishing_urls > 0,
        "context": (f"Hosted on the shared platform {platform}: anyone can create a site there, so the platform's registration date says nothing about this one." if platform else None),
    }


def cached_rdap(client: httpx.Client, domain: str) -> tuple[dict, bool]:
    key = f"rdap:{domain}"
    cached = cache_get(key)
    if cached is not None:
        return cached, True
    result = lookup(client, domain)
    cache_set(key, result, 7 * 86400 if result.get("status") == "success" else 86400)
    return result, False


def host_urls(db: Session, domain: str) -> tuple[int, int, list[str]]:
    pattern = f"^https?://{re.escape(domain)}(:[0-9]+)?([/?#]|$)"
    rows = db.execute(
        select(Indicator.id, Indicator.value)
        .where(
            Indicator.type == IndicatorType.url,
            Indicator.status == IndicatorStatus.active,
            Indicator.value.op("~*")(pattern),
        )
        .limit(500)
    ).all()
    if not rows:
        return 0, 0, []
    ids = [r.id for r in rows]
    phishing = db.scalar(
        select(func.count(func.distinct(IndicatorSource.indicator_id)))
        .join(Feed, Feed.id == IndicatorSource.feed_id)
        .where(IndicatorSource.indicator_id.in_(ids), Feed.name == "OpenPhish")
    ) or 0
    return phishing, len(ids) - phishing, [r.value for r in rows[:5]]


def analyse_domain(db: Session, domain: str, registration: dict, now: datetime) -> dict:
    ind = db.scalar(select(Indicator).where(Indicator.value == domain, Indicator.type == IndicatorType.domain))
    parent = None
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        candidate = ".".join(labels[i:])
        found = db.scalar(select(Indicator).where(Indicator.value == candidate, Indicator.type == IndicatorType.domain))
        if found is not None:
            parent = {"value": candidate, "score": found.severity_score}
            break
    phishing, malware, samples = host_urls(db, domain)
    age = age_days(registration.get("created"), now) if registration.get("status") == "success" else None
    result = assess(
        indicator_score=ind.severity_score if ind is not None else None,
        parent=parent,
        phishing_urls=phishing,
        malware_urls=malware,
        age=age,
        platform=shared_platform(domain),
    )
    return {
        "domain": domain,
        **result,
        "indicator": (
            {"id": str(ind.id), "severity_score": ind.severity_score, "status": ind.status.value}
            if ind is not None
            else None
        ),
        "parent_listed": parent,
        "urls_in_feeds": phishing + malware,
        "phishing_urls": phishing,
        "sample_urls": samples,
        "registration": {**registration, "age_days": age},
        "note": "No known threat in the configured feeds. That is not proof the domain is safe."
        if result["verdict"] == "no known threat"
        else None,
    }


def _tag(db: Session, indicator_id, name: str) -> None:
    tag = db.scalar(select(Tag).where(Tag.name == name))
    if tag is None:
        tag = Tag(name=name)
        db.add(tag)
        db.flush()
    if db.get(IndicatorTag, (indicator_id, tag.id)) is None:
        db.add(IndicatorTag(indicator_id=indicator_id, tag_id=tag.id, added_by="system"))
        db.flush()


def enrich_domains(db: Session, limit: int = PER_RUN) -> dict:
    done = select(Enrichment.indicator_id).where(Enrichment.provider == PROVIDER)
    rows = db.execute(
        select(Indicator.id, Indicator.value)
        .where(
            Indicator.type == IndicatorType.domain,
            Indicator.status == IndicatorStatus.active,
            Indicator.id.not_in(done),
        )
        .order_by(Indicator.severity_score.desc(), Indicator.last_seen.desc())
        .limit(limit)
    ).all()
    if not rows:
        return {"checked": 0}
    now = datetime.now(timezone.utc)
    saved, newly, phishing_tagged, error = [], 0, 0, None
    with httpx.Client(timeout=20, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        for r in rows:
            try:
                registration, from_cache = cached_rdap(client, r.value)
            except RdapRateLimited as e:
                error = str(e)
                break
            except httpx.HTTPError as e:
                error = type(e).__name__
                continue
            age = age_days(registration.get("created"), now) if registration.get("status") == "success" else None
            saved.append({"indicator_id": r.id, "provider": PROVIDER, "data": {**registration, "age_days": age}})
            if age is not None and age < NEW_DOMAIN_DAYS:
                _tag(db, r.id, "newly-registered")
                newly += 1
            if host_urls(db, r.value)[0]:
                _tag(db, r.id, "phishing")
                phishing_tagged += 1
            if not from_cache:
                time.sleep(1)
    if saved:
        stmt = insert(Enrichment).values(saved)
        stmt = stmt.on_conflict_do_update(
            constraint="uq_enrichment_indicator_provider",
            set_={"data": stmt.excluded.data, "fetched_at": func.now()},
        )
        db.execute(stmt)
    db.commit()
    result = {"checked": len(saved), "newly_registered": newly, "phishing": phishing_tagged}
    if error:
        result["error"] = error
    if saved:
        log_event(db, action="enrichment.domains", username="system", resource_type="indicator", details=result)
    return result
