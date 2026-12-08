import json
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.exporters import TLP_MARKINGS, safe_cell, stix_pattern, to_csv, to_stix_bundle
from app.models import TLP
from app.models import IndicatorType as T

DT = datetime(2026, 12, 8, 6, 0, tzinfo=timezone.utc)


def ind(value, kind, tlp=TLP.clear, score=85):
    return SimpleNamespace(
        id=uuid.uuid4(), value=value, type=kind, severity_score=score, confidence=90, tlp=tlp,
        status=SimpleNamespace(value="active"), first_seen=DT, last_seen=DT, created_at=DT, updated_at=DT,
    )


@pytest.mark.parametrize(
    "kind,value,expected",
    [
        (T.ip, "203.0.113.9", "[ipv4-addr:value = '203.0.113.9']"),
        (T.ip, "2001:db8::1", "[ipv6-addr:value = '2001:db8::1']"),
        (T.domain, "evil.test", "[domain-name:value = 'evil.test']"),
        (T.url, "http://x.test/a'b", "[url:value = 'http://x.test/a\\'b']"),
        (T.hash_sha256, "a" * 64, "[file:hashes.'SHA-256' = '" + "a" * 64 + "']"),
        (T.hash_md5, "b" * 32, "[file:hashes.'MD5' = '" + "b" * 32 + "']"),
        (T.hash_sha1, "c" * 40, "[file:hashes.'SHA-1' = '" + "c" * 40 + "']"),
        (T.email, "bad@evil.test", "[email-addr:value = 'bad@evil.test']"),
    ],
)
def test_stix_patterns(kind, value, expected):
    assert stix_pattern(kind, value) == expected


def test_cve_has_no_indicator_pattern():
    assert stix_pattern(T.cve, "CVE-2024-3400") is None


def make_bundle():
    return to_stix_bundle(
        [
            (ind("203.0.113.9", T.ip, tlp=TLP.green), ["Feodo Tracker"]),
            (ind("a" * 64, T.hash_sha256, tlp=TLP.amber), ["ThreatFox", "MalwareBazaar"]),
            (ind("CVE-2024-3400", T.cve), ["CISA KEV"]),
        ]
    )


def test_bundle_structure_and_markings():
    bundle = make_bundle()
    types = [o["type"] for o in bundle["objects"]]
    assert bundle["type"] == "bundle"
    assert types == ["identity", "indicator", "indicator", "vulnerability"]
    ip_obj, hash_obj, cve_obj = bundle["objects"][1:]
    assert ip_obj["object_marking_refs"] == [TLP_MARKINGS[TLP.green]]
    assert hash_obj["object_marking_refs"] == [TLP_MARKINGS[TLP.amber]]
    assert hash_obj["x_threatlens_sources"] == ["MalwareBazaar", "ThreatFox"]
    assert cve_obj["external_references"] == [{"source_name": "cve", "external_id": "CVE-2024-3400"}]
    assert ip_obj["valid_from"] == "2026-12-08T06:00:00.000Z"


def test_object_ids_are_deterministic():
    a = make_bundle()["objects"][1]["id"]
    b = make_bundle()["objects"][1]["id"]
    assert a == b and a.startswith("indicator--")


def test_bundle_is_valid_stix_21():
    stix2 = pytest.importorskip("stix2")
    parsed = stix2.parse(json.dumps(make_bundle()), allow_custom=True)
    assert len(parsed.objects) == 4


def test_safe_cell_blocks_formula_injection():
    assert safe_cell("=1+1") == "'=1+1"
    assert safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert safe_cell(["a", "b"]) == "a; b"
    assert safe_cell(None) == ""


def test_csv_has_header_and_rows():
    text = to_csv([(ind("=evil.test", T.domain), ["URLhaus"])])
    lines = text.strip().split("\r\n")
    assert lines[0].startswith("value,type,severity_score")
    assert lines[1].startswith("'=evil.test,domain,85,critical")
