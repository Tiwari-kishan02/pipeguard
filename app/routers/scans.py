"""Scan findings filter partial, JSON export, and printable HTML report routes."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan import Scan
from app.models.user import User
from app.schemas.scan import FindingItem, ScanExport, ScanSummary
from app.services.auth import get_current_user_optional
from app.services.crypto import get_or_create_csrf_token
from app.templating import templates

router = APIRouter(prefix="/scans", tags=["scans"])


def _get_authorized_scan(
    scan_id: int,
    user: User | None,
    db: Session,
) -> Scan:
    """Fetch a scan and enforce repository ownership when tied to a connected repo."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    if scan.repository_id is not None:
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to view this scan.",
            )
        if scan.repository is None or scan.repository.user_id != user.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this scan.",
            )

    return scan


def _repo_name_for_scan(scan: Scan) -> str:
    if scan.repository is not None:
        return scan.repository.full_name
    return scan.demo_repo_name or "public-demo"


@router.get("/{scan_id}/findings", response_class=HTMLResponse)
def filter_scan_findings(
    scan_id: int,
    request: Request,
    severity: str = "all",
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """HTMX partial returning severity-filtered findings table rows."""
    scan = _get_authorized_scan(scan_id, user, db)
    findings = list(scan.findings)
    if severity in {"critical", "high", "medium", "low"}:
        findings = [f for f in findings if f.severity == severity]

    return templates.TemplateResponse(
        request,
        "partials/findings_table.html",
        {
            "scan": scan,
            "findings": findings,
            "active_severity": severity,
        },
    )


@router.get("/{scan_id}/export.json")
def export_scan_json(
    scan_id: int,
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Export a scan and all findings as downloadable JSON."""
    scan = _get_authorized_scan(scan_id, user, db)
    payload = ScanExport(
        scan=ScanSummary(
            id=scan.id,
            repo_name=_repo_name_for_scan(scan),
            status=scan.status,
            trigger=scan.trigger,
            commit_sha=scan.commit_sha,
            score=scan.score,
            grade=scan.grade,
            files_scanned=scan.files_scanned,
            critical_count=scan.critical_count,
            high_count=scan.high_count,
            medium_count=scan.medium_count,
            low_count=scan.low_count,
            error_message=scan.error_message,
            created_at=scan.created_at,
            completed_at=scan.completed_at,
        ),
        findings=[FindingItem.model_validate(f) for f in scan.findings],
    )
    return JSONResponse(
        content=payload.model_dump(mode="json"),
        headers={
            "Content-Disposition": f'attachment; filename="pipeguard-scan-{scan.id}.json"',
        },
    )


@router.get("/{scan_id}/report", response_class=HTMLResponse)
def printable_scan_report(
    scan_id: int,
    request: Request,
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Render a clean printable HTML security report for a scan."""
    scan = _get_authorized_scan(scan_id, user, db)
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "report.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "scan": scan,
            "repo_name": _repo_name_for_scan(scan),
            "findings": list(scan.findings),
        },
    )
