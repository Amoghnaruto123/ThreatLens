import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, get_current_user
from app.models import User
from app.permissions import ROLE_PERMISSIONS
from app.schemas import MeOut, RefreshRequest, TokenPair, to_user_out
from app.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _issue_tokens(user: User) -> TokenPair:
    return TokenPair(
        access_token=create_access_token(str(user.id), user.role.name),
        refresh_token=create_refresh_token(str(user.id)),
    )


@router.post("/login", response_model=TokenPair)
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    user = db.scalar(
        select(User).options(joinedload(User.role)).where(User.username == form.username)
    )
    if user is None or not user.is_active or not verify_password(form.password, user.password_hash):
        log_event(db, action="auth.login", username=form.username, outcome="failure", ip=ip)
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user.last_login_at = datetime.now(timezone.utc)
    log_event(db, action="auth.login", user=user, ip=ip)
    return _issue_tokens(user)


@router.post("/refresh", response_model=TokenPair)
def refresh(body: RefreshRequest, request: Request, db: Session = Depends(get_db)):
    error = HTTPException(status_code=401, detail="Invalid or expired refresh token")
    try:
        payload = decode_token(body.refresh_token)
    except JWTError:
        raise error
    if payload.get("type") != "refresh":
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
    log_event(db, action="auth.refresh", user=user, ip=client_ip(request))
    return _issue_tokens(user)


@router.get("/me", response_model=MeOut)
def me(user: User = Depends(get_current_user)):
    permissions = sorted(ROLE_PERMISSIONS.get(user.role.name, set()))
    return MeOut(**to_user_out(user).model_dump(), permissions=permissions)
