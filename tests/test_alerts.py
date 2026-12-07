import pytest
from pydantic import ValidationError

from app.alerts import can_transition
from app.models import AlertStatus as A
from app.routers.alerts_api import RuleCreate


@pytest.mark.parametrize(
    "current,target",
    [
        (A.new, A.acknowledged), (A.new, A.in_progress), (A.new, A.closed),
        (A.acknowledged, A.in_progress), (A.acknowledged, A.resolved),
        (A.in_progress, A.resolved), (A.resolved, A.closed), (A.resolved, A.in_progress),
    ],
)
def test_allowed_transitions(current, target):
    assert can_transition(current, target)


@pytest.mark.parametrize(
    "current,target",
    [
        (A.acknowledged, A.new), (A.in_progress, A.new), (A.in_progress, A.closed),
        (A.closed, A.new), (A.closed, A.in_progress), (A.resolved, A.new),
    ],
)
def test_blocked_transitions(current, target):
    assert not can_transition(current, target)


def test_rule_name_whitespace_is_collapsed():
    assert RuleCreate(name="  Botnet   C2  ").name == "Botnet C2"


def test_rule_rejects_unknown_feed_and_bad_values():
    with pytest.raises(ValidationError):
        RuleCreate(name="x rule", feed_names=["NotAFeed"])
    with pytest.raises(ValidationError):
        RuleCreate(name="x rule", indicator_types=["planet"])
    with pytest.raises(ValidationError):
        RuleCreate(name="x rule", min_severity=101)
    with pytest.raises(ValidationError):
        RuleCreate(name="ab")


def test_rule_accepts_valid_input():
    r = RuleCreate(name="KEV watch", min_severity=70, indicator_types=["cve"], feed_names=["CISA KEV", "CISA KEV"])
    assert r.feed_names == ["CISA KEV"]
    assert r.indicator_types[0].value == "cve"
