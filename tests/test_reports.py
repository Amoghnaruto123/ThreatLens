import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

from app.models import TLP
from app.models import IncidentStatus as I
from app.models import IndicatorType as T
from app.reporting import build_report_pdf, key_findings, short, txt

NOW = datetime(2026, 12, 8, 7, 0, tzinfo=timezone.utc)


def sample_summary(sightings=14, unhealthy=False):
    return {
        "risk": {"score": 80, "parts": {"exposure": 45, "alert_pressure": 30, "incident_load": 5}},
        "indicators": {"active": 26243, "bands": {"critical": 75, "high": 9446, "medium": 12510, "low": 4212}},
        "open_alerts": {"critical": 154, "high": 2, "medium": 6, "low": 0},
        "incidents": {"open": 1, "by_status": {"investigating": 1}},
        "sightings": {"last_7_days": sightings, "hosts": 12 if sightings else 0,
                      "top_hosts": [{"host": "WS-014", "sightings": 2}] if sightings else [], "max_score": 90},
        "top_malware": [{"name": "Mirai", "count": 1130}],
        "feeds": [{"name": "URLhaus", "ok": not unhealthy, "last_polled_at": NOW, "last_status": "ok: 1 new"}],
    }


def test_key_findings_describe_the_posture():
    findings = key_findings(sample_summary())
    assert findings[0].startswith("Headline risk is 80/100 (critical)")
    assert "exposure (45 points)" in findings[0]
    assert "154 critical alerts" in findings[1]
    assert "12 hosts" in findings[2]
    assert "Mirai" in findings[3]
    assert findings[-1] == "All intelligence feeds are healthy."


def test_key_findings_quiet_network_and_bad_feed():
    findings = key_findings(sample_summary(sightings=0, unhealthy=True))
    assert any("No known-bad indicators were seen" in f for f in findings)
    assert findings[-1] == "Feeds needing attention: URLhaus."


def test_text_helpers():
    assert txt("caf\u00e9 \u2192 ok") == "caf\u00e9 ? ok"
    assert short("a" * 50, 10) == "aaaaaaa..."
    assert short("abc") == "abc"


def test_report_pdf_is_generated():
    ind = SimpleNamespace(id=uuid.uuid4(), value="a" * 64, type=T.hash_sha256, severity_score=90, tlp=TLP.clear)
    incident = SimpleNamespace(id=1, title="Escalated: Internal sighting", status=I.investigating,
                               severity_label="medium", owner="admin")
    pdf = build_report_pdf(sample_summary(), [(ind, ["ThreatFox"])], [incident], "admin", NOW)
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 2000


def test_small_shares_are_not_rounded_to_zero():
    from app.reporting import share

    assert share(75, 26243) == "<1%"
    assert share(0, 100) == "0%"
    assert share(47, 100) == "47%"
    assert share(5, 0) == "0%"
