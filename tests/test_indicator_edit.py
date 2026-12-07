import pytest
from pydantic import ValidationError

from app.routers.indicator_edit import IndicatorEdit


def test_tags_are_normalised_and_deduplicated():
    edit = IndicatorEdit(add_tags=[" QakBot ", "qakbot", "C2-Server"])
    assert edit.add_tags == ["qakbot", "c2-server"]


@pytest.mark.parametrize("bad", ["", "has space", "-lead", "x" * 31, "bad!"])
def test_invalid_tags_are_rejected(bad):
    with pytest.raises(ValidationError):
        IndicatorEdit(add_tags=[bad])


def test_techniques_are_uppercased():
    edit = IndicatorEdit(add_techniques=["t1059.001", "T1071", "t1071"])
    assert edit.add_techniques == ["T1059.001", "T1071"]


@pytest.mark.parametrize("bad", ["T12", "1059", "T1059.1", "TA0001", "T1059.0011"])
def test_invalid_techniques_are_rejected(bad):
    with pytest.raises(ValidationError):
        IndicatorEdit(add_techniques=[bad])


def test_note_limits():
    assert IndicatorEdit(note="  looks like C2  ").note == "looks like C2"
    for bad in ("", "   ", "x" * 2001):
        with pytest.raises(ValidationError):
            IndicatorEdit(note=bad)


def test_tlp_and_status_must_be_known_values():
    assert IndicatorEdit(tlp="amber").tlp.value == "amber"
    assert IndicatorEdit(status="whitelisted").status.value == "whitelisted"
    with pytest.raises(ValidationError):
        IndicatorEdit(tlp="purple")


def test_empty_edit_is_detected():
    assert IndicatorEdit().is_empty()
    assert not IndicatorEdit(note="x").is_empty()
    assert not IndicatorEdit(remove_tags=["old"]).is_empty()
