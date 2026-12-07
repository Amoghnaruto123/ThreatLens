import re
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, require_permission
from app.models import (
    TLP,
    Enrichment,
    Indicator,
    IndicatorNote,
    IndicatorSource,
    IndicatorStatus,
    IndicatorTag,
    IndicatorTechnique,
    Tag,
    User,
)
from app.scoring import compute_score, latest_activity, severity_label
from app.search import patch_document

router = APIRouter(prefix="/api/v1/indicators", tags=["annotations"])

TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,29}$")
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


class IndicatorEdit(BaseModel):
    tlp: TLP | None = None
    status: IndicatorStatus | None = None
    add_tags: list[str] = Field(default_factory=list, max_length=20)
    remove_tags: list[str] = Field(default_factory=list, max_length=20)
    add_techniques: list[str] = Field(default_factory=list, max_length=20)
    remove_techniques: list[str] = Field(default_factory=list, max_length=20)
    note: str | None = Field(default=None, min_length=1, max_length=2000)

    @field_validator("add_tags", "remove_tags")
    @classmethod
    def clean_tags(cls, values):
        out = []
        for v in values:
            v = v.strip().lower()
            if not TAG_RE.match(v):
                raise ValueError(f"invalid tag: {v!r}")
            out.append(v)
        return list(dict.fromkeys(out))

    @field_validator("add_techniques", "remove_techniques")
    @classmethod
    def clean_techniques(cls, values):
        out = []
        for v in values:
            v = v.strip().upper()
            if not TECHNIQUE_RE.match(v):
                raise ValueError(f"invalid ATT&CK technique id: {v!r}")
            out.append(v)
        return list(dict.fromkeys(out))

    @field_validator("note")
    @classmethod
    def clean_note(cls, v):
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("note must not be blank")
        return v

    def is_empty(self) -> bool:
        return (
            self.tlp is None
            and self.status is None
            and not (self.add_tags or self.remove_tags)
            and not (self.add_techniques or self.remove_techniques)
            and self.note is None
        )


def _annotations(db: Session, ind: Indicator) -> dict:
    tags = db.scalars(
        select(Tag.name)
        .join(IndicatorTag, IndicatorTag.tag_id == Tag.id)
        .where(IndicatorTag.indicator_id == ind.id)
        .order_by(Tag.name)
    ).all()
    techniques = db.scalars(
        select(IndicatorTechnique.technique_id)
        .where(IndicatorTechnique.indicator_id == ind.id)
        .order_by(IndicatorTechnique.technique_id)
    ).all()
    notes = db.scalars(
        select(IndicatorNote)
        .where(IndicatorNote.indicator_id == ind.id)
        .order_by(IndicatorNote.id.desc())
        .limit(50)
    ).all()
    return {
        "indicator": ind.value,
        "tlp": ind.tlp.value,
        "status": ind.status.value,
        "severity_score": ind.severity_score,
        "tags": list(tags),
        "techniques": list(techniques),
        "notes": [
            {"author": n.author, "body": n.body, "created_at": n.created_at} for n in notes
        ],
    }


def _rescore_one(db: Session, ind: Indicator) -> None:
    found = db.scalar(
        select(Enrichment).where(
            Enrichment.indicator_id == ind.id, Enrichment.provider == "abuseipdb"
        )
    )
    abuse = found.data.get("abuse_confidence") if found is not None else None
    sources = db.scalars(
        select(IndicatorSource)
        .options(joinedload(IndicatorSource.feed))
        .where(IndicatorSource.indicator_id == ind.id)
    ).all()
    reported = max((s.reported_at for s in sources), default=None)
    ind.severity_score = compute_score(
        confidence=ind.confidence,
        last_seen=latest_activity(ind.last_seen, reported),
        now=datetime.now(timezone.utc),
        feed_names=[s.feed.name for s in sources],
        kind=ind.type,
        status=ind.status,
        abuse_score=abuse,
    ).total


@router.get("/{indicator_id}/annotations")
def get_annotations(
    indicator_id: uuid.UUID,
    user: User = Depends(require_permission("intel.search")),
    db: Session = Depends(get_db),
):
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return _annotations(db, ind)


@router.patch("/{indicator_id}")
def edit_indicator(
    indicator_id: uuid.UUID,
    body: IndicatorEdit,
    request: Request,
    user: User = Depends(require_permission("indicators.enrich")),
    db: Session = Depends(get_db),
):
    if body.is_empty():
        raise HTTPException(status_code=422, detail="No changes supplied")
    ind = db.get(Indicator, indicator_id)
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found")

    changes: dict = {}
    if body.tlp is not None and body.tlp != ind.tlp:
        changes["tlp"] = {"from": ind.tlp.value, "to": body.tlp.value}
        ind.tlp = body.tlp
    status_changed = body.status is not None and body.status != ind.status
    if status_changed:
        changes["status"] = {"from": ind.status.value, "to": body.status.value}
        ind.status = body.status

    tags_added, tags_removed = [], []
    for name in body.add_tags:
        tag = db.scalar(select(Tag).where(Tag.name == name))
        if tag is None:
            tag = Tag(name=name)
            db.add(tag)
            db.flush()
        if db.get(IndicatorTag, (ind.id, tag.id)) is None:
            db.add(IndicatorTag(indicator_id=ind.id, tag_id=tag.id, added_by=user.username))
            tags_added.append(name)
    for name in body.remove_tags:
        tag = db.scalar(select(Tag).where(Tag.name == name))
        link = db.get(IndicatorTag, (ind.id, tag.id)) if tag is not None else None
        if link is not None:
            db.delete(link)
            tags_removed.append(name)

    techs_added, techs_removed = [], []
    for tid in body.add_techniques:
        if db.get(IndicatorTechnique, (ind.id, tid)) is None:
            db.add(IndicatorTechnique(indicator_id=ind.id, technique_id=tid, added_by=user.username))
            techs_added.append(tid)
    for tid in body.remove_techniques:
        link = db.get(IndicatorTechnique, (ind.id, tid))
        if link is not None:
            db.delete(link)
            techs_removed.append(tid)

    if body.note:
        db.add(IndicatorNote(indicator_id=ind.id, author=user.username, body=body.note))
        changes["note_added"] = True
    for key, value in (
        ("tags_added", tags_added),
        ("tags_removed", tags_removed),
        ("techniques_added", techs_added),
        ("techniques_removed", techs_removed),
    ):
        if value:
            changes[key] = value

    if not changes:
        return _annotations(db, ind)

    db.flush()
    if status_changed:
        _rescore_one(db, ind)
    db.commit()
    log_event(
        db,
        action="indicator.edit",
        user=user,
        resource_type="indicator",
        resource_id=str(ind.id),
        ip=client_ip(request),
        details=changes,
    )
    result = _annotations(db, ind)
    patch_document(
        ind.id,
        {
            "tlp": result["tlp"],
            "status": result["status"],
            "severity_score": result["severity_score"],
            "severity_label": severity_label(result["severity_score"]),
            "tags": result["tags"],
            "techniques": result["techniques"],
        },
    )
    return result
