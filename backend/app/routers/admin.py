from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, require_permission
from app.models import AuditLog, Role, User
from app.schemas import AuditOut, UserCreate, UserOut, to_user_out
from app.security import hash_password

router = APIRouter(prefix="/api/v1", tags=["admin"])


@router.get("/users", response_model=list[UserOut])
def list_users(
    admin: User = Depends(require_permission("users.manage")),
    db: Session = Depends(get_db),
):
    users = db.scalars(
        select(User).options(joinedload(User.role)).order_by(User.created_at)
    ).all()
    return [to_user_out(u) for u in users]


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(
    body: UserCreate,
    request: Request,
    admin: User = Depends(require_permission("users.manage")),
    db: Session = Depends(get_db),
):
    role = db.scalar(select(Role).where(Role.name == body.role))
    if role is None:
        raise HTTPException(status_code=400, detail="Unknown role")
    clash = db.scalar(
        select(User).where((User.username == body.username) | (User.email == body.email))
    )
    if clash is not None:
        raise HTTPException(status_code=409, detail="Username or email already exists")
    new_user = User(
        username=body.username,
        email=body.email,
        password_hash=hash_password(body.password),
        role=role,
    )
    db.add(new_user)
    db.commit()
    log_event(
        db,
        action="user.create",
        user=admin,
        resource_type="user",
        resource_id=str(new_user.id),
        ip=client_ip(request),
        details={"username": body.username, "role": role.name},
    )
    return to_user_out(new_user)


@router.get("/audit", response_model=list[AuditOut])
def list_audit(
    limit: int = Query(50, ge=1, le=500),
    user: User = Depends(require_permission("audit.view")),
    db: Session = Depends(get_db),
):
    return db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).all()
