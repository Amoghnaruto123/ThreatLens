import json
import logging
from datetime import datetime, timezone

import redis

from app.config import Settings
from app.permissions import has_permission

REDIS_CHANNEL = "threatlens:realtime"
CHANNEL_PERMISSIONS = {
    "alerts.stream": "alerts.manage",
    "indicators.high_severity": "intel.search",
    "system.health": "feeds.configure",
}
DEFAULT_CHANNELS = ("alerts.stream", "indicators.high_severity")
MAX_SUBSCRIPTIONS = 20

log = logging.getLogger("threatlens.realtime")
_client = redis.Redis.from_url(Settings().redis_url)


def valid_channel(name: str) -> bool:
    if name in CHANNEL_PERMISSIONS:
        return True
    prefix = "incidents."
    suffix = name[len(prefix):] if name.startswith(prefix) else ""
    return suffix.isascii() and suffix.isdigit()


def channel_allowed(role: str, name: str) -> bool:
    if not valid_channel(name):
        return False
    return has_permission(role, CHANNEL_PERMISSIONS.get(name, "incidents.manage"))


def publish(channel: str, payload: dict) -> None:
    message = json.dumps(
        {"channel": channel, "at": datetime.now(timezone.utc).isoformat(), "data": payload},
        default=str,
    )
    try:
        _client.publish(REDIS_CHANNEL, message)
    except redis.RedisError as e:
        log.warning("realtime publish failed: %s", e)
