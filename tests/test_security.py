import pytest
import jwt
from jwt import PyJWTError as JWTError

from app.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)


def test_password_hash_roundtrip():
    hashed = hash_password("correct horse battery")
    assert hashed != "correct horse battery"
    assert verify_password("correct horse battery", hashed)
    assert not verify_password("wrong password", hashed)
    assert not verify_password("anything", "not-a-valid-hash")


def test_access_and_refresh_tokens_are_typed():
    access = decode_token(create_access_token("u1", "soc_analyst"))
    refresh = decode_token(create_refresh_token("u1"))
    assert access["type"] == "access"
    assert access["role"] == "soc_analyst"
    assert refresh["type"] == "refresh"


def test_forged_token_is_rejected():
    forged = jwt.encode(
        {"sub": "u1", "type": "access", "role": "administrator"},
        "wrong-secret-of-a-realistic-length-for-hmac-sha256-keys",
        algorithm="HS256",
    )
    with pytest.raises(JWTError):
        decode_token(forged)
