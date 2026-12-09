"""RDAP (the successor to WHOIS): domain registration date and registrar."""
from datetime import datetime, timezone

import httpx

RDAP_URL = "https://rdap.org/domain/{}"


class RdapRateLimited(Exception):
    pass


def candidates(domain: str) -> list[str]:
    """The domain itself, then each parent down to two labels (subdomains have no registration of their own)."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)][:4]


def parse_rdap(payload: dict) -> dict:
    created = None
    for event in payload.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            created = event.get("eventDate")
            break
    registrar = None
    for entity in payload.get("entities") or []:
        if isinstance(entity, dict) and "registrar" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3])
                        break
            break
    return {"created": created, "registrar": registrar}


def age_days(created: str | None, now: datetime) -> int | None:
    if not created:
        return None
    try:
        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0, (now - dt).days)


def lookup(client: httpx.Client, domain: str) -> dict:
    for candidate in candidates(domain):
        response = client.get(RDAP_URL.format(candidate), headers={"Accept": "application/rdap+json"})
        if response.status_code == 429:
            raise RdapRateLimited("RDAP rate limit (HTTP 429)")
        if response.status_code >= 400:
            continue
        try:
            payload = response.json()
        except ValueError:
            continue
        return {"status": "success", "registered_domain": candidate, **parse_rdap(payload)}
    return {"status": "not_found"}
