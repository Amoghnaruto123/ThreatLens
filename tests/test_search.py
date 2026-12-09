import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from app.models import TLP
from app.models import IndicatorStatus as S
from app.models import IndicatorType as T
from app.search import build_query, escape_wildcard, make_document

DT = datetime(2026, 12, 7, 6, 30, tzinfo=timezone.utc)


def test_escape_wildcard_neutralises_special_characters():
    assert escape_wildcard("a*b?c\\d") == "a\\*b\\?c\\\\d"
    assert escape_wildcard("plain.example.com") == "plain.example.com"


def test_no_filters_means_match_all():
    assert build_query() == {"bool": {"must": [{"match_all": {}}], "filter": []}}


def test_zero_min_severity_adds_no_filter():
    assert build_query(min_severity=0)["bool"]["filter"] == []


def test_filters_and_text_query_are_built():
    q = build_query(
        q="evil.com", type="domain", source="URLhaus", band="high", country="US",
        status="active", malware="QakBot", min_severity=60,
    )
    filters = q["bool"]["filter"]
    assert {"term": {"type": "domain"}} in filters
    assert {"term": {"sources": "URLhaus"}} in filters
    assert {"term": {"severity_label": "high"}} in filters
    assert {"term": {"country": "US"}} in filters
    assert {"term": {"status": "active"}} in filters
    assert {"term": {"malware": "QakBot"}} in filters
    assert {"range": {"severity_score": {"gte": 60}}} in filters
    should = q["bool"]["must"][0]["bool"]["should"]
    assert should[0]["wildcard"]["value"]["value"] == "*evil.com*"


def test_user_text_cannot_inject_wildcards():
    q = build_query(q="a*b")
    should = q["bool"]["must"][0]["bool"]["should"]
    assert should[0]["wildcard"]["value"]["value"] == "*a\\*b*"


def test_make_document_maps_and_cleans_fields():
    r = SimpleNamespace(
        id=uuid.uuid4(), value="1.2.3.4", type=T.ip, severity_score=72, confidence=85,
        tlp=TLP.clear, status=S.active, first_seen=DT, last_seen=DT,
        feeds=["URLhaus", "Feodo Tracker", "URLhaus"], malware=["QakBot", None],
        country="US", asn="AS1 Example", hosting=True, abuse=42,
    )
    doc = make_document(r)
    assert doc["type"] == "ip"
    assert doc["severity_label"] == "high"
    assert doc["sources"] == ["Feodo Tracker", "URLhaus"]
    assert doc["malware"] == ["QakBot"]
    assert doc["last_seen"] == DT.isoformat()
    assert doc["abuse_confidence"] == 42


def test_make_document_handles_missing_enrichment():
    r = SimpleNamespace(
        id=uuid.uuid4(), value="evil.test", type=T.domain, severity_score=10, confidence=50,
        tlp=TLP.clear, status=S.active, first_seen=DT, last_seen=DT,
        feeds=None, malware=None, country=None, asn=None, hosting=None, abuse=None,
    )
    doc = make_document(r)
    assert doc["sources"] == [] and doc["malware"] == []
    assert doc["severity_label"] == "low"


def test_tag_and_technique_filters_are_built():
    filters = build_query(tag="c2", technique="T1071")["bool"]["filter"]
    assert {"term": {"tags": "c2"}} in filters
    assert {"term": {"techniques": "T1071"}} in filters


def test_malware_names_differing_only_in_case_are_merged():
    from app.search import canonical_malware, malware_canonical_map

    rows = [
        SimpleNamespace(malware=["SNOWLIGHT", "Snowlight"]),
        SimpleNamespace(malware=["SNOWLIGHT"]),
        SimpleNamespace(malware=["Mirai", None]),
    ]
    canonical = malware_canonical_map(rows)
    assert canonical["snowlight"] == "SNOWLIGHT"
    assert canonical_malware(["Snowlight", "SNOWLIGHT", "Mirai"], canonical) == ["Mirai", "SNOWLIGHT"]
    assert canonical_malware(["Snowlight"]) == ["Snowlight"]


def test_event_query_filters_and_text():
    from app.search import build_event_query

    q = build_event_query(q="WS-01*", source="firewall", action="allowed", matched=True)
    filters = q["bool"]["filter"]
    assert {"term": {"source": "firewall"}} in filters
    assert {"term": {"action": "allowed"}} in filters
    assert {"term": {"matched": True}} in filters
    should = q["bool"]["must"][0]["bool"]["should"]
    assert should[0]["wildcard"]["observable"]["value"] == "*WS-01\\**"
    assert should[1]["wildcard"]["host"]["value"] == "*WS-01\\**"


def test_event_query_without_filters_matches_all():
    from app.search import build_event_query

    assert build_event_query() == {"bool": {"must": [{"match_all": {}}], "filter": []}}


def test_event_documents_carry_match_severity():
    from app.search import make_event_document

    e = SimpleNamespace(occurred_at=DT, source="firewall", host="WS-014", observable="50.16.16.211",
                        observable_type="ip", action="allowed", matched_indicator_id=uuid.uuid4())
    doc = make_event_document(e, 64)
    assert doc["matched"] is True and doc["severity_label"] == "medium"
    e.matched_indicator_id = None
    doc = make_event_document(e, None)
    assert doc["matched"] is False and doc["severity_label"] is None
