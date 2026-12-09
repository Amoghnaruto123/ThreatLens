import time

from app import sessions
from app.security import create_access_token, decode_token


class FakeRedis:
    def __init__(self):
        self.store = {}
        self.ttls = {}

    def get(self, key):
        return self.store.get(key)

    def set(self, key, value, ex=None):
        self.store[key] = value
        if ex:
            self.ttls[key] = ex

    def incr(self, key):
        self.store[key] = str(int(self.store.get(key, 0)) + 1)
        return int(self.store[key])

    def expire(self, key, seconds):
        self.ttls[key] = seconds

    def ttl(self, key):
        return self.ttls.get(key, -1)

    def delete(self, key):
        self.store.pop(key, None)

    def exists(self, key):
        return 1 if key in self.store else 0

    def getdel(self, key):
        return self.store.pop(key, None)


def test_login_throttle_blocks_after_limit_and_resets():
    r = FakeRedis()
    for _ in range(5):
        assert sessions.retry_after("login:user:x", 5, client=r) == 0
        sessions.record_failure("login:user:x", 900, client=r)
    assert sessions.retry_after("login:user:x", 5, client=r) == 900
    sessions.reset("login:user:x", client=r)
    assert sessions.retry_after("login:user:x", 5, client=r) == 0


def test_revoked_tokens_are_rejected():
    r = FakeRedis()
    assert not sessions.is_revoked("abc", client=r)
    sessions.revoke("abc", time.time() + 600, client=r)
    assert sessions.is_revoked("abc", client=r)
    assert r.ttls["revoked:abc"] <= 600


def test_tokens_without_id_count_as_revoked():
    assert sessions.is_revoked(None, client=FakeRedis())
    assert sessions.is_revoked("", client=FakeRedis())


def test_expired_tokens_are_not_stored():
    r = FakeRedis()
    sessions.revoke("old", time.time() - 5, client=r)
    assert r.store == {}


def test_websocket_tickets_are_single_use():
    r = FakeRedis()
    ticket = sessions.issue_ticket("user-1", client=r)
    assert r.ttls[f"wsticket:{ticket}"] == sessions.TICKET_TTL_SECONDS
    assert sessions.redeem_ticket(ticket, client=r) == "user-1"
    assert sessions.redeem_ticket(ticket, client=r) is None


def test_malformed_tickets_are_refused_without_lookup():
    r = FakeRedis()
    for bad in ("", "short", "has spaces in it and is long enough", "x" * 200, None):
        assert sessions.redeem_ticket(bad, client=r) is None


def test_every_token_gets_a_unique_id():
    a = decode_token(create_access_token("u1", "soc_analyst"))
    b = decode_token(create_access_token("u1", "soc_analyst"))
    assert a["jti"] and b["jti"] and a["jti"] != b["jti"]
