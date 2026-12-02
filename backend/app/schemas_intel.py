import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models import TLP, IndicatorStatus, IndicatorType


class IndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    value: str
    type: IndicatorType
    severity_score: int
    confidence: int
    tlp: TLP
    status: IndicatorStatus
    first_seen: datetime
    last_seen: datetime


class SourceOut(BaseModel):
    feed: str
    source_confidence: int
    reported_at: datetime
    raw: dict | None


class IndicatorDetail(IndicatorOut):
    sources: list[SourceOut]


class IndicatorPage(BaseModel):
    items: list[IndicatorOut]
    total: int
    limit: int
    offset: int


class FeedOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    url: str
    transport: str
    schedule_minutes: int
    enabled: bool
    credentials_ref: str | None
    last_polled_at: datetime | None
    last_status: str | None


class FeedUpdate(BaseModel):
    enabled: bool | None = None
    schedule_minutes: int | None = Field(default=None, ge=5, le=1440)
