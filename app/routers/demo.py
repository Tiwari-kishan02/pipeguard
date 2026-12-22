"""Public rate-limited demo scan routes (no login required)."""

from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.scan import Scan
from app.models.user import User
from app.schemas.scan import GitHubRepoValidator
from app.services.auth import get_current_user_optional
from app.services.crypto import get_or_create_csrf_token, require_csrf
from app.services.findings_view import build_findings_view
from app.services.rate_limiter import (
    check_and_increment_rate_limit,
    get_client_ip,
    get_remaining_quota,
)
from app.services.scan_service import execute_demo_scan
from app.templating import templates

router = APIRouter(tags=["demo"])


@router.get("/demo", response_class=HTMLResponse)
def demo_page(
    request: Request,
    scan_id: int | None = None,
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Render the public repository demo scanner page."""
    csrf_token = get_or_create_csrf_token(request)
    ip = get_client_ip(request)
    remaining = get_remaining_quota(db, ip)

    scan: Scan | None = None
    if scan_id is not None:
        candidate = db.get(Scan, scan_id)
        if candidate is not None and candidate.repository_id is None:
            scan = candidate

    settings = get_settings()
    view = build_findings_view(scan)
    return templates.TemplateResponse(
        request,
        "demo.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "remaining": remaining,
            "rate_limit_max": settings.DEMO_RATE_LIMIT_COUNT,
            "scan": scan,
            "error_message": None,
            "repo_url": scan.demo_repo_name if scan else "",
            **view,
        },
    )


@router.post("/demo", response_class=HTMLResponse, dependencies=[Depends(require_csrf)])
def run_demo_scan(
    request: Request,
    repo_url: str = Form(...),
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Validate public GitHub URL, enforce 5/hr/IP rate limit, and scan synchronously."""
    settings = get_settings()
    csrf_token = get_or_create_csrf_token(request)
    ip = get_client_ip(request)

    try:
        validated = GitHubRepoValidator(repo_url=repo_url)
    except ValidationError as exc:
        msg = exc.errors()[0].get("msg", "Invalid GitHub repository URL.")
        remaining = get_remaining_quota(db, ip)
        return templates.TemplateResponse(
            request,
            "demo.html",
            {
                "user": user,
                "csrf_token": csrf_token,
                "remaining": remaining,
                "rate_limit_max": settings.DEMO_RATE_LIMIT_COUNT,
                "scan": None,
                "findings": [],
                "error_message": msg,
                "repo_url": repo_url,
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    allowed, remaining = check_and_increment_rate_limit(db, ip)
    if not allowed:
        return templates.TemplateResponse(
            request,
            "demo.html",
            {
                "user": user,
                "csrf_token": csrf_token,
                "remaining": 0,
                "rate_limit_max": settings.DEMO_RATE_LIMIT_COUNT,
                "scan": None,
                "findings": [],
                "error_message": (
                    f"Public demo rate limit reached ({settings.DEMO_RATE_LIMIT_COUNT} scans per "
                    "hour per IP). Sign in with GitHub for unlimited repository scans."
                ),
                "repo_url": repo_url,
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        )

    scan = execute_demo_scan(db=db, repo_url=validated.repo_url)
    view = build_findings_view(scan)
    return templates.TemplateResponse(
        request,
        "demo.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "remaining": remaining,
            "rate_limit_max": settings.DEMO_RATE_LIMIT_COUNT,
            "scan": scan,
            "error_message": scan.error_message if scan.status == "failed" else None,
            "repo_url": validated.repo_url,
            **view,
        },
    )
