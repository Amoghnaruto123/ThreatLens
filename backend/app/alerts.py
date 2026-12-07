from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit import log_event
from app.models import (
    Alert,
    AlertRule,
    AlertStatus,
    Feed,
    Indicator,
    IndicatorSource,
    IndicatorStatus,
    IndicatorType,
)
from app.realtime import publish
from app.scoring import severity_label

MAX_NEW_PER_RULE = 200
MAX_PUSHED_PER_RUN = 50

DEFAULT_RULES = [
    {"name": "Critical indicator", "min_severity": 80, "indicator_types": None, "feed_names": None},
    {"name": "Active botnet C2", "min_severity": 0, "indicator_types": ["ip"], "feed_names": ["Feodo Tracker"]},
]

S = AlertStatus
TRANSITIONS = {
    S.new: {S.acknowledged, S.in_progress, S.closed},
    S.acknowledged: {S.in_progress, S.resolved, S.closed},
    S.in_progress: {S.resolved},
    S.resolved: {S.closed, S.in_progress},
    S.closed: set(),
}


def can_transition(current: AlertStatus, target: AlertStatus) -> bool:
    return target in TRANSITIONS[current]


def ensure_default_rules(db: Session) -> None:
    for spec in DEFAULT_RULES:
        if db.scalar(select(AlertRule).where(AlertRule.name == spec["name"])) is None:
            db.add(AlertRule(created_by="system", **spec))
    db.commit()


def _candidates(db: Session, rule: AlertRule):
    existing = select(Alert.indicator_id).where(Alert.rule_id == rule.id)
    q = select(Indicator.id, Indicator.value, Indicator.type, Indicator.severity_score).where(
        Indicator.status == IndicatorStatus.active,
        Indicator.severity_score >= rule.min_severity,
        Indicator.id.not_in(existing),
    )
    if rule.indicator_types:
        q = q.where(Indicator.type.in_([IndicatorType(t) for t in rule.indicator_types]))
    if rule.feed_names:
        q = q.where(
            Indicator.id.in_(
                select(IndicatorSource.indicator_id)
                .join(Feed, Feed.id == IndicatorSource.feed_id)
                .where(Feed.name.in_(rule.feed_names))
            )
        )
    return db.execute(
        q.order_by(Indicator.severity_score.desc(), Indicator.last_seen.desc()).limit(MAX_NEW_PER_RULE)
    ).all()


def evaluate_rules(db: Session) -> dict:
    ensure_default_rules(db)
    rules = db.scalars(
        select(AlertRule)
        .where(AlertRule.enabled.is_(True), AlertRule.kind == "indicator")
        .order_by(AlertRule.id)
    ).all()
    by_rule = {}
    created = []
    for rule in rules:
        rows = _candidates(db, rule)
        if not rows:
            continue
        stmt = (
            insert(Alert)
            .values(
                [
                    {
                        "rule_id": rule.id,
                        "indicator_id": r.id,
                        "title": f"{rule.name}: {r.type.value} {r.value}"[:300],
                        "severity_score": r.severity_score,
                        "severity_label": severity_label(r.severity_score),
                        "status": AlertStatus.new,
                        "assignee": rule.assign_to,
                    }
                    for r in rows
                ]
            )
            .on_conflict_do_nothing(constraint="uq_alert_rule_indicator")
            .returning(Alert.id, Alert.title, Alert.severity_label, Alert.severity_score)
        )
        inserted = db.execute(stmt).all()
        if inserted:
            by_rule[rule.name] = len(inserted)
            created.extend(inserted)
    db.commit()
    for a in created[:MAX_PUSHED_PER_RUN]:
        publish("alerts.stream", {"type": "alert.created", "id": a.id, "title": a.title,
                                  "severity_label": a.severity_label, "severity_score": a.severity_score})
    if len(created) > MAX_PUSHED_PER_RUN:
        publish("alerts.stream", {"type": "alert.batch", "count": len(created)})
    result = {"rules": len(rules), "created": len(created), "by_rule": by_rule}
    if created:
        log_event(db, action="alert.raise", username="system", resource_type="alert", details=result)
    return result
