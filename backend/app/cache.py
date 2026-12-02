import json

import redis

from app.config import Settings

_client = redis.Redis.from_url(Settings().redis_url, decode_responses=True)


def cache_get(key: str):
    try:
        value = _client.get(key)
        return json.loads(value) if value else None
    except redis.RedisError:
        return None


def cache_set(key: str, value, ttl_seconds: int) -> None:
    try:
        _client.set(key, json.dumps(value), ex=ttl_seconds)
    except redis.RedisError:
        pass


def counter_get(key: str) -> int:
    try:
        return int(_client.get(key) or 0)
    except redis.RedisError:
        return 0


def counter_incr(key: str, ttl_seconds: int) -> int:
    try:
        value = _client.incr(key)
        if value == 1:
            _client.expire(key, ttl_seconds)
        return int(value)
    except redis.RedisError:
        return 0
