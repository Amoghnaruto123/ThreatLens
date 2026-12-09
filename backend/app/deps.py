import uuid

from fastapi import Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordBearer
from jwt import PyJWTError as JWTError
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import log_event
from app.db import get_db
from app.models import User
from app.permissions import has_permission
from app.security import decode_token
from app.sessions import is_revoked

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

ACCESS_COOKIE = "tl_access"
REFRESH_COOKIE = "tl_refresh"
CSRF_HEADER = "x-threatlens"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def csrf_ok(request: Request) -> bool:
    return request.method in SAFE_METHODS or request.headers.get(CSRF_HEADER) == "1"


def get_current_user(
    request: Request,
    bearer: str | None = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    error = HTTPException(
        status_code=401,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    token = bearer
    if token is None:
        token = request.cookies.get(ACCESS_COOKIE)
        if token and not csrf_ok(request):
            raise HTTPException(status_code=403, detail="Missing anti-CSRF header")
    if not token:
        raise error
    try:
        payload = decode_token(token)
    except JWTError:
        raise error
    if payload.get("type") != "access" or is_revoked(payload.get("jti")):
        raise error
    try:
        user_id = uuid.UUID(payload["sub"])
    except (KeyError, ValueError):
        raise error
    user = db.scalar(select(User).options(joinedload(User.role)).where(User.id == user_id))
    if user is None or not user.is_active:
        raise error
    return user


def require_permission(permission: str):
    def checker(
        request: Request,
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if not has_permission(user.role.name, permission):
            log_event(
                db,
                action="access.denied",
                user=user,
                outcome="denied",
                ip=client_ip(request),
                details={"permission": permission, "path": request.url.path},
            )
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return checker
