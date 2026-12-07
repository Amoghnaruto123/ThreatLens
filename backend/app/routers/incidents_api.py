import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.alerts import can_transition
from app.audit import log_event
from app.correlation import correlate
from app.db import get_db
from app.deps import client_ip, require_permission
from app.models import (
    Alert,
    AlertStatus,
    Incident,
    IncidentAlert,
    IncidentIndicator,
    IncidentStatus,
    IncidentTimeline,
    Indicator,
    IndicatorType,
    SecurityEvent,
    User,
)
from app.permissions import has_permission
from app.realtime import publish
from app.scoring import severity_label

router = APIRouter(prefix="/api/v1", tags=["incidents"])

I = IncidentStatus
INCIDENT_TRANSITIONS = {
    I.open: {I.investigating, I.contained, I.closed},
    I.investigating: {I.contained, I.closed},
    I.contained: {I.investigating, I.closed},
    I.closed: set(),
}


def can_move_incident(current: IncidentStatus, target: IncidentStatus) -> bool:
    return target in INCIDENT_TRANSITIONS[current]


class EventIn(BaseModel):
    occurred_at: datetime | None = None
    source: str = Field(min_length=1, max_length=50)
    host: str | None = Field(default=None, max_length=255)
    observable: str = Field(min_length=1, max_length=2048)
    observable_type: IndicatorType
    action: Literal["allowed", "blocked", "detected"] | None = None
    raw: dict | None = None


class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    alert_ids: list[int] = Field(default_factory=list, max_length=50)
    indicator_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    owner: str | None = Field(default=None, max_length=64)


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    owner: str | None = Field(default=None, min_length=1, max_length=64)
    note: str | None = Field(default=None, min_length=1, max_length=2000)


def _timeline(db: Session, incident_id: int, actor: str, kind: str, message: str, details=None, at=None):
    db.add(
        IncidentTimeline(
            incident_id=incident_id,
            timestamp=at or datetime.now(timezone.utc),
            actor=actor,
            kind=kind,
            message=message[:500],
            details=details,
        )
    )


def _check_owner(db: Session, username: str) -> None:
    target = db.scalar(select(User).options(joinedload(User.role)).where(User.username == username))
    if target is None or not target.is_active:
        raise HTTPException(status_code=400, detail="Owner does not exist or is inactive")
    if not has_permission(target.role.name, "incidents.manage"):
        raise HTTPException(status_code=400, detail="Owner's role cannot manage incidents")


def _link_indicator(db: Session, incident: Incident, indicator_id, actor: str) -> None:
    if db.get(IncidentIndicator, (incident.id, indicator_id)) is not None:
        return
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise HTTPException(status_code=404, detail=f"Indicator {indicator_id} not found")
    db.add(IncidentIndicator(incident_id=incident.id, indicator_id=ind.id))
    _timeline(
        db, incident.id, actor, "indicator_linked",
        f"Linked {ind.type.value} {ind.value} (score {ind.severity_score})",
        {"indicator_id": str(ind.id)},
    )
    sightings = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.matched_indicator_id == ind.id)
        .order_by(SecurityEvent.occurred_at)
        .limit(20)
    ).all()
    for ev in sightings:
        _timeline(
            db, incident.id, "system", "event_correlated",
            f"Sighting of {ind.value} on {ev.host or 'unknown host'} via {ev.source}",
            {"action": ev.action}, at=ev.occurred_at,
        )
    db.flush()


def _link_alert(db: Session, incident: Incident, alert_id: int, actor: str) -> None:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    if db.get(IncidentAlert, (incident.id, alert.id)) is None:
        db.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id))
        _timeline(db, incident.id, actor, "alert_linked", f"Linked alert #{alert.id}: {alert.title}", {"alert_id": alert.id})
        if can_transition(alert.status, AlertStatus.in_progress):
            alert.status = AlertStatus.in_progress
        db.flush()
    _link_indicator(db, incident, alert.indicator_id, actor)


def _refresh_severity(db: Session, incident: Incident) -> None:
    db.flush()
    top = db.scalar(
        select(func.max(Indicator.severity_score))
        .join(IncidentIndicator, IncidentIndicator.indicator_id == Indicator.id)
        .where(IncidentIndicator.incident_id == incident.id)
    )
    incident.severity_label = severity_label(top or 0)


def _incident_out(db: Session, inc: Incident) -> dict:
    alerts = db.scalars(
        select(Alert)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == inc.id)
        .order_by(Alert.id)
    ).all()
    indicators = db.scalars(
        select(Indicator)
        .join(IncidentIndicator, IncidentIndicator.indicator_id == Indicator.id)
        .where(IncidentIndicator.incident_id == inc.id)
        .order_by(Indicator.severity_score.desc())
    ).all()
    return {
        "id": inc.id,
        "title": inc.title,
        "status": inc.status.value,
        "severity_label": inc.severity_label,
        "owner": inc.owner,
        "created_by": inc.created_by,
        "created_at": inc.created_at,
        "updated_at": inc.updated_at,
        "alerts": [
            {"id": a.id, "title": a.title, "status": a.status.value, "severity_score": a.severity_score}
            for a in alerts
        ],
        "indicators": [
            {"id": str(i.id), "value": i.value, "type": i.type.value, "severity_score": i.severity_score}
            for i in indicators
        ],
    }


def _open_incident(db: Session, title: str, owner: str, actor: str) -> Incident:
    inc = Incident(title=title[:300], status=IncidentStatus.open, severity_label="low", owner=owner, created_by=actor)
    db.add(inc)
    db.flush()
    _timeline(db, inc.id, actor, "created", f"Incident opened by {actor}")
    return inc


@router.post("/events")
def ingest_events(
    body: EventBatch,
    user: User = Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    return correlate(db, body.events, user)


@router.get("/events")
def list_events(
    matched: bool | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    filters = []
    if matched is True:
        filters.append(SecurityEvent.matched_indicator_id.is_not(None))
    elif matched is False:
        filters.append(SecurityEvent.matched_indicator_id.is_(None))
    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(*filters)) or 0
    rows = db.scalars(
        select(SecurityEvent).where(*filters).order_by(SecurityEvent.occurred_at.desc()).limit(limit).offset(offset)
    ).all()
    return {
        "total": total,
        "items": [
            {
                "id": e.id, "occurred_at": e.occurred_at, "source": e.source, "host": e.host,
                "observable": e.observable, "observable_type": e.observable_type, "action": e.action,
                "matched_indicator_id": str(e.matched_indicator_id) if e.matched_indicator_id else None,
            }
            for e in rows
        ],
    }


@router.post("/incidents", status_code=201)
def create_incident(
    body: IncidentCreate,
    request: Request,
    user: User = Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    if body.owner:
        _check_owner(db, body.owner)
    inc = _open_incident(db, body.title.strip(), body.owner or user.username, user.username)
    for alert_id in dict.fromkeys(body.alert_ids):
        _link_alert(db, inc, alert_id, user.username)
    for indicator_id in dict.fromkeys(body.indicator_ids):
        _link_indicator(db, inc, indicator_id, user.username)
    _refresh_severity(db, inc)
    db.commit()
    log_event(db, action="incident.create", user=user, resource_type="incident",
              resource_id=str(inc.id), ip=client_ip(request), details={"title": inc.title})
    return _incident_out(db, inc)


@router.post("/alerts/{alert_id}/escalate", status_code=201)
def escalate_alert(
    alert_id: int,
    request: Request,
    user: User = Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    existing = db.scalar(
        select(IncidentAlert.incident_id)
        .join(Incident, Incident.id == IncidentAlert.incident_id)
        .where(IncidentAlert.alert_id == alert.id, Incident.status != IncidentStatus.closed)
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail=f"Alert already belongs to open incident #{existing}")
    inc = _open_incident(db, f"Escalated: {alert.title}", user.username, user.username)
    _link_alert(db, inc, alert.id, user.username)
    _refresh_severity(db, inc)
    db.commit()
    log_event(db, action="incident.escalate", user=user, resource_type="incident",
              resource_id=str(inc.id), ip=client_ip(request), details={"alert_id": alert.id})
    return _incident_out(db, inc)


@router.get("/incidents")
def list_incidents(
    status: IncidentStatus | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    filters = [Incident.status == status] if status is not None else []
    total = db.scalar(select(func.count()).select_from(Incident).where(*filters)) or 0
    rows = db.scalars(
        select(Incident).where(*filters).order_by(Incident.updated_at.desc()).limit(limit).offset(offset)
    ).all()
    return {
        "total": total,
        "items": [
            {"id": i.id, "title": i.title, "status": i.status.value, "severity_label": i.severity_label,
             "owner": i.owner, "created_at": i.created_at, "updated_at": i.updated_at}
            for i in rows
        ],
    }


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: int,
    user: User = Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _incident_out(db, inc)


@router.get("/incidents/{incident_id}/timeline")
def get_timeline(
    incident_id: int,
    user: User = Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    if db.get(Incident, incident_id) is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    rows = db.scalars(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident_id)
        .order_by(IncidentTimeline.timestamp, IncidentTimeline.id)
    ).all()
    return [
        {"timestamp": t.timestamp, "actor": t.actor, "kind": t.kind, "message": t.message, "details": t.details}
        for t in rows
    ]


@router.patch("/incidents/{incident_id}")
def update_incident(
    incident_id: int,
    body: IncidentUpdate,
    request: Request,
    user: User = Depends(require_permission("incidents.manage")),
    db: Session = Depends(get_db),
):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    changes = {}
    if body.status is not None and body.status != inc.status:
        if not can_move_incident(inc.status, body.status):
            raise HTTPException(
                status_code=409,
                detail=f"Cannot move incident from {inc.status.value} to {body.status.value}",
            )
        _timeline(db, inc.id, user.username, "status_change", f"Status {inc.status.value} -> {body.status.value}")
        changes["status"] = {"from": inc.status.value, "to": body.status.value}
        inc.status = body.status
    if body.owner is not None and body.owner != inc.owner:
        _check_owner(db, body.owner)
        _timeline(db, inc.id, user.username, "owner_change", f"Owner {inc.owner} -> {body.owner}")
        changes["owner"] = {"from": inc.owner, "to": body.owner}
        inc.owner = body.owner
    if body.note is not None:
        note = body.note.strip()
        if not note:
            raise HTTPException(status_code=422, detail="Note must not be blank")
        _timeline(db, inc.id, user.username, "note", note)
        changes["note_added"] = True
    if changes:
        db.commit()
        publish(f"incidents.{inc.id}", {"type": "incident.updated", "id": inc.id,
                                        "status": inc.status.value, "changes": changes})
        log_event(db, action="incident.update", user=user, resource_type="incident",
                  resource_id=str(inc.id), ip=client_ip(request), details=changes)
    return _incident_out(db, inc)
