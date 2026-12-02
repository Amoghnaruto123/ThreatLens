import httpx

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_DAYS = 90


class AbuseIPDBRateLimited(Exception):
    pass


def normalize_abuse(payload: dict) -> dict:
    data = payload.get("data") or {}
    return {
        "status": "success",
        "abuse_confidence": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "distinct_reporters": data.get("numDistinctUsers"),
        "last_reported_at": data.get("lastReportedAt"),
        "usage_type": data.get("usageType"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "is_tor": data.get("isTor"),
        "is_whitelisted": data.get("isWhitelisted"),
        "country_code": data.get("countryCode"),
    }


def check_ip(client: httpx.Client, ip: str, key: str) -> dict:
    response = client.get(
        CHECK_URL,
        params={"ipAddress": ip, "maxAgeInDays": MAX_AGE_DAYS},
        headers={"Key": key, "Accept": "application/json"},
    )
    if response.status_code == 429:
        raise AbuseIPDBRateLimited("AbuseIPDB daily limit reached (HTTP 429)")
    response.raise_for_status()
    return normalize_abuse(response.json())
