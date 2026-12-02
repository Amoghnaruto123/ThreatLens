from datetime import datetime, timezone

from app.feeds.base import build, normalize_value, parse_time
from app.feeds.ingest import _dedupe
from app.models import IndicatorType


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


def test_ip_is_validated_and_canonicalised():
    assert normalize_value(IndicatorType.ip, " 1.2.3.4 ") == "1.2.3.4"
    assert normalize_value(IndicatorType.ip, "not-an-ip") is None


def test_domain_is_lowercased_and_trailing_dot_removed():
    assert normalize_value(IndicatorType.domain, "Evil.Example.COM.") == "evil.example.com"


def test_hash_is_lowercased():
    assert normalize_value(IndicatorType.hash_sha256, "ABCDEF") == "abcdef"


def test_url_keeps_case_but_is_trimmed():
    assert normalize_value(IndicatorType.url, " http://x.test/Path ") == "http://x.test/Path"


def test_empty_value_is_rejected():
    assert normalize_value(IndicatorType.domain, "   ") is None


def test_parse_time_handles_feed_formats():
    assert parse_time("2024-05-13 12:34:56 UTC") == utc(2024, 5, 13, 12, 34, 56)
    assert parse_time("2024-05-13") == utc(2024, 5, 13)
    assert parse_time(None) is None
    assert parse_time("garbage") is None


def test_build_clamps_confidence_and_orders_timestamps():
    item = build(IndicatorType.ip, "8.8.8.8", 250, utc(2024, 1, 2), utc(2024, 1, 1), {})
    assert item.confidence == 100
    assert item.last_seen >= item.first_seen


def test_dedupe_merges_duplicates_keeping_best_values():
    a = build(IndicatorType.domain, "Evil.com", 40, utc(2024, 1, 5), utc(2024, 1, 6), {})
    b = build(IndicatorType.domain, "evil.com.", 90, utc(2024, 1, 1), utc(2024, 1, 9), {})
    merged = _dedupe([a, b])
    assert len(merged) == 1
    assert merged[0].confidence == 90
    assert merged[0].first_seen == utc(2024, 1, 1)
    assert merged[0].last_seen == utc(2024, 1, 9)


def test_same_value_different_type_is_not_merged():
    a = build(IndicatorType.ip, "1.2.3.4", 50, utc(2024, 1, 1), utc(2024, 1, 1), {})
    b = build(IndicatorType.domain, "1.2.3.4", 50, utc(2024, 1, 1), utc(2024, 1, 1), {})
    assert len(_dedupe([a, b])) == 2
