import httpx
import pytest

from app.feeds import malwarebazaar
from app.feeds.base import FeedError, normalize_value
from app.feeds.cisa_kev import CisaKevAdapter
from app.feeds.malwarebazaar import MalwareBazaarAdapter
from app.feeds.openphish import OpenPhishAdapter
from app.models import IndicatorType as T


def client_for(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_cve_normalisation():
    assert normalize_value(T.cve, " cve-2024-3400 ") == "CVE-2024-3400"
    assert normalize_value(T.cve, "CVE-2021-44228") == "CVE-2021-44228"
    assert normalize_value(T.cve, "not-a-cve") is None
    assert normalize_value(T.cve, "CVE-24-1") is None


def test_cisa_kev_parses_and_flags_ransomware():
    payload = {
        "vulnerabilities": [
            {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS",
             "vulnerabilityName": "Command Injection", "dateAdded": "2024-04-12",
             "knownRansomwareCampaignUse": "Known", "dueDate": "2024-04-19"},
            {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j",
             "vulnerabilityName": "RCE", "dateAdded": "2021-12-10",
             "knownRansomwareCampaignUse": "Unknown", "dueDate": "2021-12-24"},
            {"cveID": "garbage"},
        ]
    }
    with client_for(lambda r: httpx.Response(200, json=payload)) as c:
        items = CisaKevAdapter().fetch(c, "https://example.test/kev.json")
    assert [i.value for i in items] == ["CVE-2024-3400", "CVE-2021-44228"]
    assert items[0].confidence == 100 and items[1].confidence == 95
    assert items[0].type == T.cve
    assert items[0].raw["product"] == "PAN-OS"


def test_openphish_keeps_only_http_urls():
    text = "https://a.test/login\n\n# comment\nftp://x.test/file\n  http://b.test/verify  \n"
    with client_for(lambda r: httpx.Response(200, text=text)) as c:
        items = OpenPhishAdapter().fetch(c, "https://example.test/feed.txt")
    assert [i.value for i in items] == ["https://a.test/login", "http://b.test/verify"]
    assert all(i.type == T.url and i.raw["category"] == "phishing" for i in items)


def test_malwarebazaar_emits_all_three_hashes(monkeypatch):
    monkeypatch.setattr(malwarebazaar, "require_abusech_key", lambda: "test-key")
    sample = {
        "query_status": "ok",
        "data": [{
            "sha256_hash": "A" * 64, "sha1_hash": "B" * 40, "md5_hash": "C" * 32,
            "first_seen": "2026-12-07 05:00:00", "last_seen": None,
            "signature": "AgentTesla", "file_type": "exe", "tags": ["stealer"],
        }],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Auth-Key"] == "test-key"
        assert b"get_recent" in request.content
        return httpx.Response(200, json=sample)

    with client_for(handler) as c:
        items = MalwareBazaarAdapter().fetch(c, "https://example.test/api/v1/")
    assert {i.type for i in items} == {T.hash_sha256, T.hash_sha1, T.hash_md5}
    assert all(i.value == i.value.lower() for i in items)
    assert items[0].raw["malware"] == "AgentTesla"


def test_malwarebazaar_handles_empty_and_error(monkeypatch):
    monkeypatch.setattr(malwarebazaar, "require_abusech_key", lambda: "test-key")
    with client_for(lambda r: httpx.Response(200, json={"query_status": "no_results"})) as c:
        assert MalwareBazaarAdapter().fetch(c, "https://example.test/") == []
    with client_for(lambda r: httpx.Response(200, json={"query_status": "unknown_auth_key"})) as c:
        with pytest.raises(FeedError):
            MalwareBazaarAdapter().fetch(c, "https://example.test/")
