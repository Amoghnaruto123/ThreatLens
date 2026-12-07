import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.alerts import can_transition, evaluate_rules
from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, require_permission
from app.feeds.registry import ADAPTERS
from app.models import Alert, AlertRule, AlertStatus, IndicatorType, User
from app.permissions import has_permission
from app.realtime import publish

router = APIRouter(prefix="/api/v1", tags=["alerts"])


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: int
    indicator_id: uuid.UUID
    title: str
    severity_score: int
    severity_label: str
    status: AlertStatus
    assignee: str | None
    created_at: datetime
    updated_at: datetime


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class AlertUpdate(BaseModel):
    status: AlertStatus | None = None
    assignee: str | None = Field(default=None, min_length=1, max_length=64)
    unassign: bool = False


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    enabled: bool
    min_severity: int
    indicator_types: list[str] | None
    feed_names: list[str] | None
    assign_to: str | None
    created_by: str | None
    kind: str


class RuleCreate(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    min_severity: int = Field(default=80, ge=0, le=100)
    indicator_types: list[IndicatorType] | None = Field(default=None, max_length=8)
    feed_names: list[str] | None = Field(default=None, max_length=10)
    assign_to: str | None = Field(default=None, max_length=64)

    @field_validator("name")
    @classmethod
    def clean_name(cls, v):
        v = " ".join(v.split())
        if len(v) < 3:
            raise ValueError("name too short")
        return v

    @field_validator("feed_names")
    @classmethod
    def known_feeds(cls, v):
        if v is None:
            return v
        unknown = [n for n in v if n not in ADAPTERS]
        if unknown:
            raise ValueError(f"unknown feed(s): {unknown}")
        return list(dict.fromkeys(v))


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    min_severity: int | None = Field(default=None, ge=0, le=100)


def _check_assignee(db: Session, username: str) -> None:
    target = db.scalar(
        select(User).options(joinedload(User.role)).where(User.username == username)
    )
    if target is None or not target.is_active:
        raise HTTPException(status_code=400, detail="Assignee does not exist or is inactive")
    if not has_permission(target.role.name, "alerts.manage"):
        raise HTTPException(status_code=400, detail="Assignee's role cannot work alerts")


@router.get("/alerts", response_model=AlertPage)
def list_alerts(
    status: AlertStatus | None = None,
    label: Literal["critical", "high", "medium", "low"] | None = None,
    assignee: str | None = Query(None, max_length=64),
    rule_id: int | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    filters = []
    if status is not None:
        filters.append(Alert.status == status)
    if label is not None:
        filters.append(Alert.severity_label == label)
    if assignee is not None:
        filters.append(Alert.assignee == assignee)
    if rule_id is not None:
        filters.append(Alert.rule_id == rule_id)
    total = db.scalar(select(func.count()).select_from(Alert).where(*filters)) or 0
    rows = db.scalars(
        select(Alert)
        .where(*filters)
        .order_by(Alert.severity_score.desc(), Alert.created_at.desc(), Alert.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return AlertPage(
        items=[AlertOut.model_validate(a) for a in rows], total=total, limit=limit, offset=offset
    )


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: int,
    body: AlertUpdate,
    request: Request,
    user: User = Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    changes = {}
    if body.status is not None and body.status != alert.status:
        if not can_transition(alert.status, body.status):
            raise HTTPException(
                status_code=409,
                detail=f"Cannot move alert from {alert.status.value} to {body.status.value}",
            )
        changes["status"] = {"from": alert.status.value, "to": body.status.value}
        alert.status = body.status
    if body.unassign and alert.assignee is not None:
        changes["assignee"] = {"from": alert.assignee, "to": None}
        alert.assignee = None
    elif body.assignee is not None and body.assignee != alert.assignee:
        _check_assignee(db, body.assignee)
        changes["assignee"] = {"from": alert.assignee, "to": body.assignee}
        alert.assignee = body.assignee
    if changes:
        db.commit()
        log_event(
            db, action="alert.update", user=user, resource_type="alert",
            resource_id=str(alert.id), ip=client_ip(request), details=changes,
        )
        db.refresh(alert)
        publish("alerts.stream", {"type": "alert.updated", "id": alert.id,
                                  "status": alert.status.value, "assignee": alert.assignee})
    return AlertOut.model_validate(alert)


@router.get("/alert-rules", response_model=list[RuleOut])
def list_rules(
    user: User = Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    rules = db.scalars(select(AlertRule).order_by(AlertRule.id)).all()
    return [RuleOut.model_validate(r) for r in rules]


@router.post("/alert-rules", response_model=RuleOut, status_code=201)
def create_rule(
    body: RuleCreate,
    request: Request,
    user: User = Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    if db.scalar(select(AlertRule).where(AlertRule.name == body.name)) is not None:
        raise HTTPException(status_code=409, detail="A rule with that name already exists")
    if body.assign_to:
        _check_assignee(db, body.assign_to)
    rule = AlertRule(
        name=body.name,
        min_severity=body.min_severity,
        indicator_types=[t.value for t in body.indicator_types] if body.indicator_types else None,
        feed_names=body.feed_names,
        assign_to=body.assign_to,
        created_by=user.username,
    )
    db.add(rule)
    db.commit()
    log_event(
        db, action="alert_rule.create", user=user, resource_type="alert_rule",
        resource_id=str(rule.id), ip=client_ip(request), details=body.model_dump(mode="json"),
    )
    return RuleOut.model_validate(rule)


@router.patch("/alert-rules/{rule_id}", response_model=RuleOut)
def update_rule(
    rule_id: int,
    body: RuleUpdate,
    request: Request,
    user: User = Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    rule = db.get(AlertRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(rule, key, value)
    db.commit()
    if changes:
        log_event(
            db, action="alert_rule.update", user=user, resource_type="alert_rule",
            resource_id=str(rule.id), ip=client_ip(request), details=changes,
        )
    return RuleOut.model_validate(rule)


@router.post("/alert-rules/evaluate")
def evaluate_now(
    user: User = Depends(require_permission("alerts.manage")),
    db: Session = Depends(get_db),
):
    return evaluate_rules(db)
