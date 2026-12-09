import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db import engine


def _expect_blocked(sql: str) -> None:
    with engine.connect() as conn:
        trans = conn.begin()
        try:
            conn.execute(
                text("INSERT INTO audit_log (action, outcome) VALUES ('test.insert', 'success')")
            )
            with pytest.raises(DBAPIError, match="append-only|permission denied"):
                conn.execute(text(sql))
        finally:
            trans.rollback()


def test_update_is_blocked():
    _expect_blocked("UPDATE audit_log SET outcome = 'tampered'")


def test_delete_is_blocked():
    _expect_blocked("DELETE FROM audit_log")


def test_truncate_is_blocked():
    _expect_blocked("TRUNCATE audit_log")
