import pytest
from pydantic import ValidationError

from app.correlation import match_candidates
from app.models import IncidentStatus as I
from app.models import IndicatorType as T
from app.routers.incidents_api import EventBatch, EventIn, can_move_incident


def test_url_matches_itself_and_its_domain():
    assert match_candidates("http://Evil.Example.com/x", T.url) == [
        ("http://Evil.Example.com/x", T.url),
        ("evil.example.com", T.domain),
    ]


def test_url_with_ip_host_matches_the_ip():
    assert match_candidates("http://203.0.113.9:8080/bin.sh", T.url)[1] == ("203.0.113.9", T.ip)


def test_plain_domain_is_normalised():
    assert match_candidates("Evil.COM.", T.domain) == [("evil.com", T.domain)]


def test_invalid_observable_gives_no_candidates():
    assert match_candidates("not-an-ip", T.ip) == []


@pytest.mark.parametrize(
    "current,target",
    [(I.open, I.investigating), (I.open, I.closed), (I.investigating, I.contained),
     (I.contained, I.closed), (I.contained, I.investigating)],
)
def test_allowed_incident_moves(current, target):
    assert can_move_incident(current, target)


@pytest.mark.parametrize(
    "current,target",
    [(I.closed, I.open), (I.closed, I.investigating), (I.investigating, I.open), (I.contained, I.open)],
)
def test_blocked_incident_moves(current, target):
    assert not can_move_incident(current, target)


def test_event_validation():
    assert EventIn(source="fw", observable="1.2.3.4", observable_type="ip", action="blocked").action == "blocked"
    with pytest.raises(ValidationError):
        EventIn(source="fw", observable="x", observable_type="planet")
    with pytest.raises(ValidationError):
        EventIn(source="fw", observable="1.2.3.4", observable_type="ip", action="exploded")
    with pytest.raises(ValidationError):
        EventBatch(events=[])
