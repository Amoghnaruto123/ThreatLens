from datetime import datetime, timezone

import httpx
import pytest

from app.enrichment.domain_service import assess, clean_domain
from app.enrichment.rdap import age_days, candidates, lookup, parse_rdap

NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)

RDAP = {
    "events": [
        {"eventAction": "registration", "eventDate": "2026-11-29T10:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-11-29T10:00:00Z"},
    ],
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]]}],
}


def test_candidates_walk_up_to_two_labels():
    assert candidates("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert candidates("example.com") == ["example.com"]


def test_parse_rdap_and_age():
    info = parse_rdap(RDAP)
    assert info == {"created": "2026-11-29T10:00:00Z", "registrar": "Example Registrar"}
    assert age_days(info["created"], NOW) == 9
    assert age_days(None, NOW) is None
    assert age_days("not a date", NOW) is None
    assert parse_rdap({}) == {"created": None, "registrar": None}


def test_lookup_falls_back_to_parent_domain():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/s.example.com"):
            return httpx.Response(404)
        return httpx.Response(200, json=RDAP)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = lookup(client, "s.example.com")
    assert result["status"] == "success" and result["registered_domain"] == "example.com"


@pytest.mark.parametrize(
    "value,expected",
    [("Evil.Example.COM.", "evil.example.com"), ("xn--80ak6aa92e.com", "xn--80ak6aa92e.com"),
     ("1.2.3.4", None), ("not a domain", None), ("-bad.com", None), ("localhost", None)],
)
def test_clean_domain(value, expected):
    assert clean_domain(value) == expected


def test_quiet_domain_has_no_known_threat():
    r = assess(indicator_score=None, parent=None, phishing_urls=0, malware_urls=0, age=4000)
    assert r["verdict"] == "no known threat" and r["reasons"] == []


def test_listed_domain_is_malicious():
    r = assess(indicator_score=72, parent=None, phishing_urls=0, malware_urls=0, age=None)
    assert r["verdict"] == "malicious"


def test_new_phishing_domain_is_flagged_both_ways():
    r = assess(indicator_score=None, parent=None, phishing_urls=3, malware_urls=0, age=5)
    assert r["verdict"] == "malicious" and r["newly_registered"] and r["known_phishing"]
    assert len(r["reasons"]) == 2


def test_old_site_hosting_phishing_is_only_suspicious():
    r = assess(indicator_score=None, parent=None, phishing_urls=1, malware_urls=0, age=3000)
    assert r["verdict"] == "suspicious"
    assert "compromised" in r["reasons"][0]["text"]


def test_newly_registered_alone_is_suspicious():
    r = assess(indicator_score=None, parent={"value": "example.com", "score": 50}, phishing_urls=0, malware_urls=0, age=10)
    assert r["verdict"] == "suspicious" and r["newly_registered"] and len(r["reasons"]) == 2


def test_shared_platform_detection():
    from app.enrichment.domain_service import shared_platform

    assert shared_platform("zermelo-ravzani-velkuko.pages.dev") == "pages.dev"
    assert shared_platform("someone.github.io") == "github.io"
    assert shared_platform("pages.dev") is None
    assert shared_platform("evilpages.dev") is None


def test_phishing_site_on_shared_platform_is_malicious_despite_old_platform():
    r = assess(indicator_score=None, parent=None, phishing_urls=1, malware_urls=0, age=2289, platform="pages.dev")
    assert r["verdict"] == "malicious"
    assert "compromised" not in r["reasons"][0]["text"]
    assert "pages.dev" in r["context"]


def test_ordinary_old_domain_keeps_the_compromised_caveat():
    r = assess(indicator_score=None, parent=None, phishing_urls=1, malware_urls=0, age=2289)
    assert r["verdict"] == "suspicious" and r["context"] is None
