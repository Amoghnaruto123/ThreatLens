from datetime import datetime, timedelta, timezone

import pytest

from app.models import IndicatorStatus as S
from app.models import IndicatorType as T
from app.scoring import (
    compute_score,
    confidence_points,
    corroboration_points,
    recency_points,
    severity_label,
)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
ALL_FEEDS = ["Feodo Tracker", "URLhaus", "ThreatFox"]

# (confidence, age, feeds, type, status, expected_total, expected_label)
CASES = [
    (85, timedelta(hours=12), ["Feodo Tracker"], T.ip, S.active, 76, "high"),
    (85, timedelta(days=265), ["Feodo Tracker"], T.ip, S.active, 51, "medium"),
    (75, timedelta(days=2), ["ThreatFox"], T.hash_sha256, S.active, 67, "high"),
    (90, timedelta(days=10), ALL_FEEDS, T.domain, S.active, 80, "critical"),
    (100, timedelta(0), ["Feodo Tracker"], T.hash_sha256, S.whitelisted, 0, "low"),
    (100, timedelta(0), ["Feodo Tracker"], T.hash_sha256, S.expired, 25, "low"),
    (50, timedelta(days=100), [], T.url, S.active, 28, "low"),
    (0, timedelta(days=200), ["SomeNewFeed"], T.ip, S.active, 12, "low"),
    (60, timedelta(days=3), ["URLhaus", "URLhaus"], T.url, S.active, 60, "high"),
]


@pytest.mark.parametrize("conf,age,feeds,kind,status,total,label", CASES)
def test_exact_scores(conf, age, feeds, kind, status, total, label):
    result = compute_score(
        confidence=conf, last_seen=NOW - age, now=NOW, feed_names=feeds, kind=kind, status=status
    )
    assert result.total == total
    assert result.label == label


@pytest.mark.parametrize(
    "age,points",
    [
        (timedelta(0), 25),
        (timedelta(days=1), 25),
        (timedelta(days=1, seconds=1), 20),
        (timedelta(days=7), 20),
        (timedelta(days=7, seconds=1), 12),
        (timedelta(days=30), 12),
        (timedelta(days=90), 5),
        (timedelta(days=91), 0),
    ],
)
def test_recency_boundaries(age, points):
    assert recency_points(age) == points


@pytest.mark.parametrize("conf,points", [(0, 0), (1, 0), (3, 1), (50, 20), (65, 26), (85, 34), (100, 40), (250, 40)])
def test_confidence_points(conf, points):
    assert confidence_points(conf) == points


@pytest.mark.parametrize("count,points", [(0, 0), (1, 0), (2, 10), (3, 15), (5, 15)])
def test_corroboration_points(count, points):
    assert corroboration_points(count) == points


@pytest.mark.parametrize(
    "score,label",
    [(100, "critical"), (80, "critical"), (79, "high"), (60, "high"), (59, "medium"), (40, "medium"), (39, "low"), (0, "low")],
)
def test_label_boundaries(score, label):
    assert severity_label(score) == label


def test_future_last_seen_counts_as_fresh():
    result = compute_score(
        confidence=0, last_seen=NOW + timedelta(days=5), now=NOW, feed_names=[], kind=T.ip, status=S.active
    )
    assert result.recency == 25


def test_breakdown_sums_to_total():
    r = compute_score(
        confidence=90, last_seen=NOW - timedelta(days=10), now=NOW, feed_names=ALL_FEEDS, kind=T.domain, status=S.active
    )
    assert r.confidence + r.recency + r.corroboration + r.reputation + r.type == r.total
