from app.routers.dashboard_api import risk_score


def test_quiet_environment_scores_zero():
    assert risk_score(0, 0, 0) == {"score": 0, "parts": {"exposure": 0, "alert_pressure": 0, "incident_load": 0}}


def test_parts_are_weighted_and_capped():
    r = risk_score(90, 3, 1)
    assert r["parts"] == {"exposure": 45, "alert_pressure": 9, "incident_load": 5}
    assert r["score"] == 59


def test_maximum_is_100():
    assert risk_score(100, 50, 20)["score"] == 100


def test_bad_inputs_are_clamped():
    assert risk_score(250, -4, -1)["parts"] == {"exposure": 50, "alert_pressure": 0, "incident_load": 0}
