import httpx
import pytest

from app.enrichment.malwarebazaar_lookup import MalwareBazaarError, hash_kind, lookup, summarize, vendor_verdict
from app.models import IndicatorType as T


def test_hash_kind_detects_type_and_rejects_junk():
    assert hash_kind("A" * 64) == T.hash_sha256
    assert hash_kind("b" * 40) == T.hash_sha1
    assert hash_kind(" " + "c" * 32 + " ") == T.hash_md5
    assert hash_kind("z" * 64) is None
    assert hash_kind("abc") is None


@pytest.mark.parametrize(
    "entry,expected",
    [
        ({"verdict": "Malicious activity"}, "malicious"),
        ({"verdict": "Suspicious activity"}, "suspicious"),
        ({"verdict": "No threats detected"}, "clean"),
        ({"status": "MALICIOUS", "scanner_count": 36, "scanner_match": 25}, "malicious"),
        ({"verdict": "not malicious"}, "clean"),
        ({"score": "10"}, "malicious"),
        ({"score": 6}, "suspicious"),
        ({"score": 1}, "clean"),
        ({"malware_family": "AgentTesla"}, "malicious"),
        ([{"verdict": "clean"}, {"verdict": "malicious"}], "malicious"),
        ({"link": "https://example.test"}, None),
        ("free text", None),
    ],
)
def test_vendor_verdicts(entry, expected):
    assert vendor_verdict(entry) == expected


SAMPLE = {
    "query_status": "ok",
    "data": [{
        "sha256_hash": "a" * 64,
        "signature": "Mirai",
        "file_type": "elf",
        "file_name": "bins.sh",
        "tags": ["mirai"],
        "vendor_intel": {
            "ReversingLabs": {"status": "MALICIOUS", "scanner_count": 36, "scanner_match": 25},
            "Triage": {"score": "10", "malware_family": "mirai"},
            "ANY.RUN": [{"verdict": "Malicious activity"}],
            "UnpacMe": {"link": "https://example.test"},
            "Intezer": {"verdict": "no threats"},
        },
    }],
}


def test_summarize_builds_ratio_and_av_detection():
    s = summarize(SAMPLE)
    assert s["found"] and s["signature"] == "Mirai"
    assert s["verdict_ratio"] == {"flagged": 3, "assessed": 4, "vendors": 5}
    assert s["av_detection"] == {"matched": 25, "scanned": 36}
    assert {"vendor": "UnpacMe", "verdict": "unknown"} in s["vendors"]


def test_summarize_not_found_and_errors():
    assert summarize({"query_status": "hash_not_found"}) == {"found": False}
    with pytest.raises(MalwareBazaarError):
        summarize({"query_status": "illegal_hash"})


def test_lookup_sends_key_and_query():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Auth-Key"] == "k"
        assert b"query=get_info" in request.content
        assert b"hash=" + b"a" * 64 in request.content
        return httpx.Response(200, json=SAMPLE)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert lookup(client, "a" * 64, "k")["found"]


# Real vendor_intel formats observed from MalwareBazaar for a Mirai shell script (Dec 2026).
@pytest.mark.parametrize(
    "entry,expected",
    [
        ({"malware_family": None, "score": "1", "tags": ["linux"], "signatures": []}, "clean"),
        ({"verdict": "NotCategorized", "hitscount": 0, "detections": []}, None),
        ({"detection": None, "link": "https://mwdb.cert.pl/sample/x/"}, None),
        ([{"detection": "suspicious", "link": "https://www.spamhaus.org/hbl/"}], "suspicious"),
        ({"malware_family": "mirai", "score": "1"}, "malicious"),
    ],
)
def test_real_vendor_formats(entry, expected):
    assert vendor_verdict(entry) == expected
