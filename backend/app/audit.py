from sqlalchemy.orm import Session

from app.models import AuditLog, User


def log_event(
    db: Session,
    *,
    action: str,
    user: User | None = None,
    username: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    outcome: str = "success",
    ip: str | None = None,
    details: dict | None = None,
) -> None:
    name = user.username if user is not None else username
    entry = AuditLog(
        user_id=user.id if user is not None else None,
        username=name[:64] if name else None,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip,
        details=details,
    )
    db.add(entry)
    db.commit()
