import uuid

from fastapi import Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import log_event
from app.db import get_db
from app.models import User
from app.permissions import has_permission
from app.security import decode_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    error = HTTPException(
        status_code=401,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_token(token)
    except JWTError:
        raise error
    if payload.get("type") != "access":
        raise error
    try:
        user_id = uuid.UUID(payload["sub"])
    except (KeyError, ValueError):
        raise error
    user = db.scalar(
        select(User).options(joinedload(User.role)).where(User.id == user_id)
    )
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
