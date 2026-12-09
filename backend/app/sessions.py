"""Short-lived security state kept in Redis: login throttling, token revocation and WebSocket tickets."""
import logging
import re
import secrets
import time

import redis

from app.config import Settings

log = logging.getLogger("threatlens.sessions")
_client = redis.Redis.from_url(Settings().redis_url, decode_responses=True)

TICKET_TTL_SECONDS = 30
_TICKET_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")


def _c(client):
    return client if client is not None else _client


def retry_after(key: str, limit: int, client=None) -> int:
    """Seconds until another attempt is allowed, or 0 if not throttled. Fails open if Redis is down."""
    try:
        count = int(_c(client).get(key) or 0)
        if count < limit:
            return 0
        return max(1, int(_c(client).ttl(key)))
    except redis.RedisError as e:
        log.warning("login throttle unavailable: %s", e)
        return 0


def record_failure(key: str, window_seconds: int, client=None) -> None:
    try:
        count = _c(client).incr(key)
        if count == 1:
            _c(client).expire(key, window_seconds)
    except redis.RedisError as e:
        log.warning("login throttle unavailable: %s", e)


def reset(key: str, client=None) -> None:
    try:
        _c(client).delete(key)
    except redis.RedisError:
        pass


def revoke(jti: str | None, exp: float, client=None) -> None:
    ttl = int(exp - time.time())
    if not jti or ttl <= 0:
        return
    try:
        _c(client).set(f"revoked:{jti}", "1", ex=ttl)
    except redis.RedisError as e:
        log.warning("token revocation unavailable: %s", e)


def is_revoked(jti: str | None, client=None) -> bool:
    if not jti:
        return True  # tokens issued before revocation support have no id and are no longer accepted
    try:
        return bool(_c(client).exists(f"revoked:{jti}"))
    except redis.RedisError as e:
        log.warning("token revocation check unavailable: %s", e)
        return False


def issue_ticket(user_id: str, client=None) -> str:
    ticket = secrets.token_urlsafe(32)
    _c(client).set(f"wsticket:{ticket}", user_id, ex=TICKET_TTL_SECONDS)
    return ticket


def redeem_ticket(ticket: str, client=None) -> str | None:
    """Single use: the ticket is deleted as it is read."""
    if not isinstance(ticket, str) or not _TICKET_RE.match(ticket):
        return None
    try:
        return _c(client).getdel(f"wsticket:{ticket}")
    except redis.RedisError:
        return None
