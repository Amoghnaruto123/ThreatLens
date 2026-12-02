import ipaddress

import httpx

BATCH_URL = "http://ip-api.com/batch"
FIELDS = "status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,asname,hosting,proxy,query"
BATCH_SIZE = 100
PAUSE_SECONDS = 5


class GeoRateLimited(Exception):
    pass


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def chunked(items, size: int):
    items = list(items)
    for start in range(0, len(items), size):
        yield items[start : start + size]


def normalize_geo(item: dict) -> dict:
    if item.get("status") != "success":
        return {"status": "fail", "message": item.get("message", "lookup failed")}
    return {
        "status": "success",
        "country": item.get("country"),
        "country_code": item.get("countryCode"),
        "region": item.get("regionName"),
        "city": item.get("city"),
        "lat": item.get("lat"),
        "lon": item.get("lon"),
        "isp": item.get("isp"),
        "org": item.get("org"),
        "asn": item.get("as"),
        "as_name": item.get("asname"),
        "hosting": item.get("hosting"),
        "proxy": item.get("proxy"),
    }


def fetch_batch(client: httpx.Client, ips: list[str]) -> dict[str, dict]:
    response = client.post(BATCH_URL, params={"fields": FIELDS}, json=ips)
    if response.status_code == 429:
        raise GeoRateLimited("ip-api.com rate limit hit (HTTP 429)")
    response.raise_for_status()
    return {
        item["query"]: normalize_geo(item) for item in response.json() if item.get("query")
    }
