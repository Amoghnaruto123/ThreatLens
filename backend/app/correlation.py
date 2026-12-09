from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import log_event
from app.feeds.base import normalize_value
from app.models import (
    Alert,
    AlertRule,
    AlertStatus,
    Incident,
    IncidentIndicator,
    IncidentStatus,
    IncidentTimeline,
    Indicator,
    IndicatorStatus,
    IndicatorType,
    SecurityEvent,
)
from app.realtime import publish
from app.scoring import severity_label
from app.search import index_events_since

SIGHTING_RULE = "Internal sighting of known indicator"


def match_candidates(observable: str, kind: IndicatorType) -> list[tuple[str, IndicatorType]]:
    value = normalize_value(kind, observable)
    if value is None:
        return []
    out = [(value, kind)]
    if kind == IndicatorType.url:
        try:
            host = urlsplit(value).hostname
        except ValueError:
            host = None
        if host:
            ip = normalize_value(IndicatorType.ip, host)
            if ip:
                out.append((ip, IndicatorType.ip))
            else:
                domain = normalize_value(IndicatorType.domain, host)
                if domain:
                    out.append((domain, IndicatorType.domain))
    return out


def ensure_sighting_rule(db: Session) -> AlertRule:
    rule = db.scalar(select(AlertRule).where(AlertRule.name == SIGHTING_RULE))
    if rule is None:
        rule = AlertRule(name=SIGHTING_RULE, kind="sighting", min_severity=0, created_by="system")
        db.add(rule)
        db.flush()
    return rule


def correlate(db: Session, events, user=None) -> dict:
    rule = ensure_sighting_rule(db)
    first_new_id = (db.scalar(select(func.max(SecurityEvent.id))) or 0) + 1
    now = datetime.now(timezone.utc)
    matched = suppressed = alerts_created = 0
    created_alerts = []
    incident_updates = []
    for e in events:
        match = None
        for value, kind in match_candidates(e.observable, e.observable_type):
            match = db.scalar(select(Indicator).where(Indicator.value == value, Indicator.type == kind))
            if match is not None:
                break
        occurred = e.occurred_at or now
        db.add(
            SecurityEvent(
                occurred_at=occurred,
                source=e.source,
                host=e.host,
                observable=e.observable,
                observable_type=e.observable_type.value,
                action=e.action,
                raw=e.raw,
                matched_indicator_id=match.id if match is not None else None,
            )
        )
        if match is None:
            continue
        if match.status == IndicatorStatus.whitelisted:
            suppressed += 1
            continue
        matched += 1
        result = db.execute(
            insert(Alert)
            .values(
                rule_id=rule.id,
                indicator_id=match.id,
                title=f"Internal sighting: {e.observable_type.value} {e.observable} on {e.host or 'unknown host'}"[:300],
                severity_score=match.severity_score,
                severity_label=severity_label(match.severity_score),
                status=AlertStatus.new,
                assignee=rule.assign_to,
            )
            .on_conflict_do_nothing(constraint="uq_alert_rule_indicator")
            .returning(Alert.id, Alert.title, Alert.severity_label, Alert.severity_score)
        )
        created = result.first()
        if created is not None:
            alerts_created += 1
            created_alerts.append(created)
        open_incidents = db.scalars(
            select(IncidentIndicator.incident_id)
            .join(Incident, Incident.id == IncidentIndicator.incident_id)
            .where(IncidentIndicator.indicator_id == match.id, Incident.status != IncidentStatus.closed)
        ).all()
        for incident_id in open_incidents:
            incident_updates.append((incident_id, match.value, e.host, e.source))
            db.add(
                IncidentTimeline(
                    incident_id=incident_id,
                    timestamp=occurred,
                    actor="system",
                    kind="event_correlated",
                    message=f"Sighting of {match.value} on {e.host or 'unknown host'} via {e.source}"[:500],
                    details={"action": e.action},
                )
            )
    db.commit()
    for a in created_alerts:
        publish("alerts.stream", {"type": "alert.created", "id": a.id, "title": a.title,
                                  "severity_label": a.severity_label, "severity_score": a.severity_score})
    for incident_id, value, host, source in incident_updates:
        publish(f"incidents.{incident_id}", {"type": "timeline.event_correlated", "incident_id": incident_id,
                                             "message": f"Sighting of {value} on {host or 'unknown host'} via {source}"})
    index_events_since(db, first_new_id)
    result = {
        "received": len(events),
        "matched": matched,
        "suppressed": suppressed,
        "alerts_created": alerts_created,
    }
    log_event(
        db,
        action="events.ingest",
        user=user,
        username=None if user is not None else "system",
        resource_type="security_event",
        details=result,
    )
    return result
