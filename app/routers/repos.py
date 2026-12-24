"""Dashboard, repository connection, and synchronous scan routes."""

from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.lesson_progress import LessonProgress
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.user import User
from app.schemas.scan import parse_github_repo_input
from app.services.auth import get_current_user_optional, require_current_user
from app.services.crypto import decrypt_token, get_or_create_csrf_token, require_csrf
from app.services.findings_view import build_findings_view, parse_json_list
from app.services.github import fetch_repo_metadata, fetch_user_repositories
from app.services.scan_service import execute_repo_scan, process_queued_scans
from app.templating import templates

router = APIRouter(tags=["repos"])

_CONNECT_ERROR_MESSAGES: dict[str, str] = {
    "invalid": "Please enter a valid GitHub repository (owner/repo or https://github.com/owner/repo).",
    "not_found": "That GitHub repository was not found or is inaccessible with your account.",
    "github_error": "Could not verify repository metadata with GitHub right now. Please try again.",
}


def _wants_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/html" in accept and "application/json" not in accept


def _get_owned_repo(repo_id: int, user: User, db: Session) -> Repository:
    """Load a repository and verify the current user owns it."""
    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if repo.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this repository.",
        )
    return repo


@router.get("/projects")
def projects_redirect(user: User | None = Depends(get_current_user_optional)):
    """Redirect /projects to /dashboard when signed in, or /auth/login otherwise."""
    target = "/dashboard" if user is not None else "/auth/login"
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    error: str | None = None,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Display connected repositories and user's GitHub repositories available to connect."""
    csrf_token = get_or_create_csrf_token(request)
    connected_repos = list(
        db.scalars(
            select(Repository)
            .where(Repository.user_id == user.id)
            .order_by(Repository.created_at.desc())
        ).all()
    )
    connected_map = {repo.full_name.lower(): repo for repo in connected_repos}

    github_repos: list[dict] = []
    github_error: str | None = None
    if user.encrypted_token:
        try:
            token = decrypt_token(user.encrypted_token)
            github_repos = await fetch_user_repositories(token)
        except Exception:
            github_error = (
                "Could not fetch your GitHub repository list right now. "
                "You can still connect a repository manually below."
            )

    latest_scores: dict[int, Scan] = {}
    queued_counts: dict[int, int] = {}
    repo_stacks: dict[int, list[str]] = {}
    total_open_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    scored_values: list[int] = []
    for repo in connected_repos:
        repo_stacks[repo.id] = parse_json_list(repo.detected_stack)
        latest = db.scalar(
            select(Scan)
            .where(Scan.repository_id == repo.id, Scan.status == "completed")
            .order_by(Scan.created_at.desc())
            .limit(1)
        )
        if latest is not None:
            latest_scores[repo.id] = latest
            if latest.score is not None:
                scored_values.append(latest.score)
            total_open_sev["critical"] += latest.critical_count
            total_open_sev["high"] += latest.high_count
            total_open_sev["medium"] += latest.medium_count
            total_open_sev["low"] += latest.low_count
        q_count = db.scalar(
            select(func.count(Scan.id)).where(
                Scan.repository_id == repo.id,
                Scan.status == "queued",
            )
        )
        if q_count:
            queued_counts[repo.id] = int(q_count)

    avg_score = round(sum(scored_values) / len(scored_values)) if scored_values else None
    lessons_read = int(
        db.scalar(select(func.count(LessonProgress.id)).where(LessonProgress.user_id == user.id))
        or 0
    )
    issues_fixed = int(sum((r.issues_fixed_total or 0) for r in connected_repos))
    connect_error = _CONNECT_ERROR_MESSAGES.get(error or "") if error else None

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "connected_repos": connected_repos,
            "connected_map": connected_map,
            "github_repos": github_repos,
            "github_error": github_error,
            "connect_error": connect_error,
            "latest_scores": latest_scores,
            "queued_counts": queued_counts,
            "repo_stacks": repo_stacks,
            "avg_score": avg_score,
            "total_open_sev": total_open_sev,
            "lessons_read": lessons_read,
            "issues_fixed": issues_fixed,
        },
    )


@router.post("/repos/connect", dependencies=[Depends(require_csrf)])
def connect_repository(
    request: Request,
    full_name: str = Form(...),
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Validate and connect a GitHub repository to the authenticated user's account."""
    try:
        normalized = parse_github_repo_input(full_name)
    except ValueError as exc:
        if _wants_html(request):
            return RedirectResponse(
                url=f"/dashboard?error={quote('invalid')}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = db.scalar(
        select(Repository).where(
            Repository.user_id == user.id,
            Repository.full_name == normalized,
        )
    )
    if existing is not None:
        return RedirectResponse(url=f"/repos/{existing.id}", status_code=status.HTTP_303_SEE_OTHER)

    token: str | None = None
    if user.encrypted_token:
        try:
            token = decrypt_token(user.encrypted_token)
        except ValueError:
            token = None

    try:
        meta = fetch_repo_metadata(normalized, access_token=token)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            if _wants_html(request):
                return RedirectResponse(
                    url="/dashboard?error=not_found",
                    status_code=status.HTTP_303_SEE_OTHER,
                )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"GitHub repository '{normalized}' was not found or is inaccessible.",
            ) from exc
        if _wants_html(request):
            return RedirectResponse(
                url="/dashboard?error=github_error",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to query repository metadata from GitHub.",
        ) from exc
    except httpx.HTTPError as exc:
        if _wants_html(request):
            return RedirectResponse(
                url="/dashboard?error=github_error",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Network error while verifying repository on GitHub.",
        ) from exc

    repo = Repository(
        user_id=user.id,
        github_repo_id=meta.get("id"),
        full_name=meta.get("full_name", normalized),
        default_branch=meta.get("default_branch", "main"),
        is_private=bool(meta.get("private", False)),
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return RedirectResponse(url=f"/repos/{repo.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/repos/{repo_id}", response_class=HTMLResponse)
def repo_detail(
    repo_id: int,
    request: Request,
    severity: str = "all",
    category: str = "all",
    file: str = "",
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Render repository security posture, stack, grouped findings, breakdown, and trend chart."""
    repo = _get_owned_repo(repo_id, user, db)
    csrf_token = get_or_create_csrf_token(request)
    settings = get_settings()

    scans = list(
        db.scalars(
            select(Scan).where(Scan.repository_id == repo.id).order_by(Scan.created_at.desc())
        ).all()
    )

    latest_scan = scans[0] if scans else None
    latest_completed = next((s for s in scans if s.status == "completed"), None)
    queued_count = sum(1 for s in scans if s.status == "queued")

    display_scan = latest_completed or latest_scan
    view = build_findings_view(display_scan, severity=severity, category=category, file_query=file)
    repo_stack = view["detected_stack"] or parse_json_list(repo.detected_stack)

    completed_chronological = [s for s in reversed(scans) if s.status == "completed"]
    chart_labels = [s.created_at.strftime("%b %d %H:%M") for s in completed_chronological]
    chart_scores = [s.score if s.score is not None else 0 for s in completed_chronological]

    return templates.TemplateResponse(
        request,
        "repo.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "repo": repo,
            "scans": scans,
            "latest_scan": latest_scan,
            "display_scan": display_scan,
            "repo_stack": repo_stack,
            "queued_count": queued_count,
            "chart_labels": chart_labels,
            "chart_scores": chart_scores,
            "webhook_url": f"{settings.BASE_URL}/webhooks/github",
            "badge_url": f"{settings.BASE_URL}/badge/{repo.id}.svg",
            "is_owner_view": True,
            **view,
        },
    )


@router.post("/repos/{repo_id}/badge-toggle", dependencies=[Depends(require_csrf)])
def toggle_repo_badge(
    repo_id: int,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Toggle opt-in public SVG score badge for a repository (private by default)."""
    repo = _get_owned_repo(repo_id, user, db)
    repo.badge_enabled = not bool(repo.badge_enabled)
    db.commit()
    return RedirectResponse(url=f"/repos/{repo.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/repos/{repo_id}/delete", dependencies=[Depends(require_csrf)])
def delete_repository(
    repo_id: int,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Delete a connected project and cascade-delete all of its scans and findings."""
    repo = _get_owned_repo(repo_id, user, db)
    db.delete(repo)
    db.commit()
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/repos/{repo_id}/scan", dependencies=[Depends(require_csrf)])
def trigger_repo_scan(
    repo_id: int,
    request: Request,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Run a synchronous security scan on the repository."""
    repo = _get_owned_repo(repo_id, user, db)
    scan = Scan(repository_id=repo.id, status="queued", trigger="manual")
    db.add(scan)
    db.commit()
    db.refresh(scan)

    execute_repo_scan(db=db, repo=repo, scan=scan)

    if request.headers.get("HX-Request") == "true":
        return Response(
            status_code=status.HTTP_200_OK,
            headers={"HX-Redirect": f"/repos/{repo.id}"},
        )
    return RedirectResponse(url=f"/repos/{repo.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/repos/{repo_id}/run-queued", dependencies=[Depends(require_csrf)])
def run_queued_for_repo(
    repo_id: int,
    request: Request,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Synchronously process queued webhook scans for this repository."""
    repo = _get_owned_repo(repo_id, user, db)
    process_queued_scans(db=db, max_scans=3, repo_id=repo.id)

    if request.headers.get("HX-Request") == "true":
        return Response(
            status_code=status.HTTP_200_OK,
            headers={"HX-Redirect": f"/repos/{repo.id}"},
        )
    return RedirectResponse(url=f"/repos/{repo.id}", status_code=status.HTTP_303_SEE_OTHER)
