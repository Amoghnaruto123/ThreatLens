import hashlib
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import log_event
from app.db import get_db
from app.deps import client_ip, require_permission
from app.models import Incident, IncidentStatus, Report, User
from app.reporting import build_report_pdf
from app.routers.dashboard_api import summary as dashboard_summary
from app.routers.export_api import _rows as export_rows

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])
REPORTS_DIR = Path(__file__).resolve().parents[3] / "data" / "reports"


def _out(r: Report) -> dict:
    return {
        "id": r.id,
        "title": r.title,
        "created_by": r.created_by,
        "created_at": r.created_at,
        "size_bytes": r.size_bytes,
        "sha256": r.sha256,
    }


@router.post("", status_code=201)
def create_report(
    request: Request,
    user: User = Depends(require_permission("reports.generate")),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    summary = dashboard_summary(user=user, db=db)
    critical = export_rows(db, min_severity=80, type=None, source=None, include_red=False, limit=20)
    incidents = db.scalars(
        select(Incident)
        .where(Incident.status != IncidentStatus.closed)
        .order_by(Incident.updated_at.desc())
        .limit(15)
    ).all()
    pdf = build_report_pdf(summary, critical, incidents, user.username, now)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report = Report(
        title=f"Threat intelligence report {now:%Y-%m-%d %H:%M} UTC",
        created_by=user.username,
        filename="pending",
        size_bytes=len(pdf),
        sha256=hashlib.sha256(pdf).hexdigest(),
    )
    db.add(report)
    db.flush()
    report.filename = f"report-{report.id}-{now:%Y%m%d-%H%M%S}.pdf"
    (REPORTS_DIR / report.filename).write_bytes(pdf)
    db.commit()
    log_event(db, action="report.generate", user=user, resource_type="report",
              resource_id=str(report.id), ip=client_ip(request), details={"size_bytes": len(pdf)})
    return _out(report)


@router.get("")
def list_reports(
    user: User = Depends(require_permission("reports.generate")),
    db: Session = Depends(get_db),
):
    return [_out(r) for r in db.scalars(select(Report).order_by(Report.id.desc()).limit(100)).all()]


@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    request: Request,
    user: User = Depends(require_permission("reports.generate")),
    db: Session = Depends(get_db),
):
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    path = (REPORTS_DIR / report.filename).resolve()
    if path.parent != REPORTS_DIR.resolve() or not path.is_file():
        raise HTTPException(status_code=404, detail="Report file is missing")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != report.sha256:
        log_event(db, action="report.download", user=user, resource_type="report", resource_id=str(report.id),
                  outcome="failure", ip=client_ip(request), details={"reason": "integrity check failed"})
        raise HTTPException(status_code=409, detail="Report file failed its integrity check")
    log_event(db, action="report.download", user=user, resource_type="report",
              resource_id=str(report.id), ip=client_ip(request))
    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report.filename}"'},
    )
