import httpx
import pytest

from app.enrichment.abuseipdb import AbuseIPDBRateLimited, check_ip, normalize_abuse

SAMPLE = {
    "data": {
        "ipAddress": "203.0.113.9",
        "abuseConfidenceScore": 87,
        "totalReports": 42,
        "numDistinctUsers": 17,
        "lastReportedAt": "2026-12-01T10:00:00+00:00",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example Hosting",
        "domain": "example.test",
        "isTor": False,
        "isWhitelisted": False,
        "countryCode": "NL",
    }
}


def make_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_normalize_abuse_maps_fields():
    out = normalize_abuse(SAMPLE)
    assert out["status"] == "success"
    assert out["abuse_confidence"] == 87
    assert out["total_reports"] == 42
    assert out["distinct_reporters"] == 17
    assert out["country_code"] == "NL"


def test_check_ip_sends_key_and_parses_response():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Key"] == "test-key"
        assert request.headers["Accept"] == "application/json"
        assert request.url.params["ipAddress"] == "203.0.113.9"
        assert request.url.params["maxAgeInDays"] == "90"
        return httpx.Response(200, json=SAMPLE)

    with make_client(handler) as client:
        assert check_ip(client, "203.0.113.9", "test-key")["abuse_confidence"] == 87


def test_check_ip_raises_on_rate_limit():
    with make_client(lambda request: httpx.Response(429)) as client:
        with pytest.raises(AbuseIPDBRateLimited):
            check_ip(client, "203.0.113.9", "test-key")


def test_check_ip_raises_on_invalid_key():
    with make_client(lambda request: httpx.Response(401)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            check_ip(client, "203.0.113.9", "bad-key")
