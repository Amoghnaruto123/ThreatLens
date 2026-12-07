import ipaddress
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from app.config import Settings
from app.models import IndicatorType


class FeedError(Exception):
    pass


class FeedConfigError(FeedError):
    """The feed cannot run because configuration (such as an API key) is missing."""


@dataclass
class NormalizedIndicator:
    value: str
    type: IndicatorType
    confidence: int
    first_seen: datetime
    last_seen: datetime
    raw: dict = field(default_factory=dict)


CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

HASH_TYPES = (IndicatorType.hash_md5, IndicatorType.hash_sha1, IndicatorType.hash_sha256)


def parse_time(value) -> datetime | None:
    if not value:
        return None
    text = str(value).replace(" UTC", "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def normalize_value(kind: IndicatorType, value: str) -> str | None:
    value = (value or "").strip()
    if not value:
        return None
    if kind == IndicatorType.ip:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None
    if kind == IndicatorType.domain:
        return value.lower().rstrip(".")
    if kind == IndicatorType.cve:
        value = value.upper()
        return value if CVE_RE.match(value) else None
    if kind in HASH_TYPES:
        return value.lower()
    return value


def build(kind, value, confidence, first_seen, last_seen, raw) -> NormalizedIndicator | None:
    clean = normalize_value(kind, value)
    if clean is None:
        return None
    first = first_seen or datetime.now(timezone.utc)
    last = max(first, last_seen or first)
    return NormalizedIndicator(clean, kind, max(0, min(100, int(confidence))), first, last, raw)


def require_abusech_key() -> str:
    key = Settings().abusech_auth_key
    if not key:
        raise FeedConfigError("ABUSECH_AUTH_KEY is not set in .env")
    return key


class FeedAdapter(ABC):
    name: str
    default_url: str
    default_schedule_minutes: int = 60
    credentials_ref: str | None = None

    @abstractmethod
    def fetch(self, client: httpx.Client, url: str) -> list[NormalizedIndicator]:
        ...
