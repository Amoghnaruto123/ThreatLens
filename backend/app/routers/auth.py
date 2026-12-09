import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from jwt import PyJWTError as JWTError
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import log_event
from app.config import Settings
from app.db import get_db
from app.deps import ACCESS_COOKIE, CSRF_HEADER, REFRESH_COOKIE, client_ip, get_current_user
from app.models import User
from app.permissions import ROLE_PERMISSIONS
from app.schemas import MeOut, RefreshRequest, TokenPair, to_user_out
from app.security import create_access_token, create_refresh_token, decode_token, verify_password
from app.sessions import TICKET_TTL_SECONDS, is_revoked, issue_ticket, record_failure, reset, retry_after, revoke

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

LOGIN_WINDOW_SECONDS = 15 * 60
MAX_FAILURES_PER_USER = 5
MAX_FAILURES_PER_IP = 30


def _issue_tokens(user: User) -> TokenPair:
    return TokenPair(
        access_token=create_access_token(str(user.id), user.role.name),
        refresh_token=create_refresh_token(str(user.id)),
    )


def _set_cookies(response: JSONResponse, tokens: TokenPair) -> None:
    s = Settings()
    response.set_cookie(
        ACCESS_COOKIE, tokens.access_token, max_age=s.access_token_minutes * 60,
        httponly=True, samesite="strict", secure=s.cookie_secure, path="/api",
    )
    response.set_cookie(
        REFRESH_COOKIE, tokens.refresh_token, max_age=s.refresh_token_days * 86400,
        httponly=True, samesite="strict", secure=s.cookie_secure, path="/api/v1/auth",
    )


def _clear_cookies(response: JSONResponse) -> None:
    response.delete_cookie(ACCESS_COOKIE, path="/api")
    response.delete_cookie(REFRESH_COOKIE, path="/api/v1/auth")


def _require_csrf(request: Request) -> None:
    if request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status_code=403, detail="Missing anti-CSRF header")


@router.post("/login", response_model=TokenPair)
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    ip = client_ip(request) or "unknown"
    user_key = f"login:user:{form.username.strip().lower()[:64]}"
    ip_key = f"login:ip:{ip}"
    wait = max(
        retry_after(user_key, MAX_FAILURES_PER_USER),
        retry_after(ip_key, MAX_FAILURES_PER_IP),
    )
    if wait:
        log_event(db, action="auth.login", username=form.username, outcome="rate_limited", ip=ip)
        raise HTTPException(
            status_code=429,
            detail="Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )

    user = db.scalar(
        select(User).options(joinedload(User.role)).where(User.username == form.username)
    )
    if user is None or not user.is_active or not verify_password(form.password, user.password_hash):
        record_failure(user_key, LOGIN_WINDOW_SECONDS)
        record_failure(ip_key, LOGIN_WINDOW_SECONDS)
        log_event(db, action="auth.login", username=form.username, outcome="failure", ip=ip)
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    reset(user_key)
    user.last_login_at = datetime.now(timezone.utc)
    log_event(db, action="auth.login", user=user, ip=ip)
    tokens = _issue_tokens(user)
    response = JSONResponse(tokens.model_dump())
    _set_cookies(response, tokens)
    return response


@router.post("/refresh")
def refresh(request: Request, body: RefreshRequest | None = None, db: Session = Depends(get_db)):
    from_cookie = body is None
    if from_cookie:
        _require_csrf(request)
    token = body.refresh_token if body is not None else request.cookies.get(REFRESH_COOKIE)
    error = HTTPException(status_code=401, detail="Invalid or expired refresh token")
    if not token:
        raise error
    try:
        payload = decode_token(token)
    except JWTError:
        raise error
    if payload.get("type") != "refresh" or is_revoked(payload.get("jti")):
        raise error
    try:
        user_id = uuid.UUID(payload["sub"])
    except (KeyError, ValueError):
        raise error
    user = db.scalar(select(User).options(joinedload(User.role)).where(User.id == user_id))
    if user is None or not user.is_active:
        raise error
    log_event(db, action="auth.refresh", user=user, ip=client_ip(request))
    tokens = _issue_tokens(user)
    if from_cookie:
        response = JSONResponse({"ok": True})
        _set_cookies(response, tokens)
        return response
    return JSONResponse(tokens.model_dump())


@router.post("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    if request.cookies.get(ACCESS_COOKIE) or request.cookies.get(REFRESH_COOKIE):
        _require_csrf(request)
    auth = request.headers.get("authorization", "")
    bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else None
    user = None
    for raw in (bearer, request.cookies.get(ACCESS_COOKIE), request.cookies.get(REFRESH_COOKIE)):
        if not raw:
            continue
        try:
            payload = decode_token(raw)
        except JWTError:
            continue
        revoke(payload.get("jti"), float(payload.get("exp", 0)))
        if user is None:
            try:
                user = db.get(User, uuid.UUID(payload["sub"]))
            except (KeyError, ValueError):
                pass
    if user is not None:
        log_event(db, action="auth.logout", user=user, ip=client_ip(request))
    response = JSONResponse({"ok": True})
    _clear_cookies(response)
    return response


@router.get("/me", response_model=MeOut)
def me(user: User = Depends(get_current_user)):
    permissions = sorted(ROLE_PERMISSIONS.get(user.role.name, set()))
    return MeOut(**to_user_out(user).model_dump(), permissions=permissions)


@router.get("/ws-ticket")
def ws_ticket(user: User = Depends(get_current_user)):
    return {"ticket": issue_ticket(str(user.id)), "expires_in": TICKET_TTL_SECONDS}
