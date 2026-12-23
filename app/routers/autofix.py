"""Safe autofix diff preview, .diff download, and explicit Pull Request creation routes."""

import re
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.repository import Repository
from app.models.scan import Scan
from app.models.user import User
from app.scanners.zip_fetcher import ScanError, fetch_and_extract_repo
from app.services.auth import require_current_user
from app.services.autofix import generate_autofix_patches
from app.services.crypto import decrypt_token, get_or_create_csrf_token, require_csrf
from app.services.github import GitHubPRError, create_autofix_pull_request
from app.templating import templates

router = APIRouter(tags=["autofix"])


def _owned_repo(repo_id: int, user: User, db: Session) -> Repository:
    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if repo.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")
    return repo


def _load_patches_for_repo(repo: Repository, scan: Scan, token: str | None):
    target_paths = {
        f.file_path for f in scan.findings if f.autofix_available and not f.in_test_or_docs
    }
    if not target_paths:
        return []
    file_contents: dict[str, str] = {}
    with fetch_and_extract_repo(
        repo_full_name=repo.full_name,
        ref=scan.commit_sha or repo.default_branch,
        token=token,
    ) as files:
        for rel_path, disk_path in files:
            if rel_path in target_paths:
                try:
                    file_contents[rel_path] = disk_path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
    return generate_autofix_patches(file_contents, list(scan.findings))


def _decrypt_or_none(encrypted: str | None) -> str | None:
    if not encrypted:
        return None
    try:
        return decrypt_token(encrypted)
    except ValueError:
        return None


@router.get("/repos/{repo_id}/autofix", response_class=HTMLResponse)
def preview_autofix_diffs(
    repo_id: int,
    request: Request,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Display full unified diffs for safe autofixes before the user decides to open a PR."""
    repo = _owned_repo(repo_id, user, db)
    csrf_token = get_or_create_csrf_token(request)
    latest_scan = db.scalar(
        select(Scan)
        .where(Scan.repository_id == repo.id, Scan.status == "completed")
        .order_by(Scan.created_at.desc())
        .limit(1)
    )

    patches = []
    error_message: str | None = None
    if latest_scan is not None:
        token = _decrypt_or_none(user.encrypted_token)
        try:
            patches = _load_patches_for_repo(repo, latest_scan, token)
        except ScanError as exc:
            error_message = str(exc)

    return templates.TemplateResponse(
        request,
        "autofix.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "repo": repo,
            "scan": latest_scan,
            "patches": patches,
            "error_message": error_message,
            "offer_diff_download": False,
            "pr_url": None,
        },
    )


@router.post("/repos/{repo_id}/autofix.diff", dependencies=[Depends(require_csrf)])
def download_autofix_diff(
    repo_id: int,
    selected_files: list[str] = Form(default=[]),
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Return selected safe autofix patches as a downloadable unified .diff file."""
    repo = _owned_repo(repo_id, user, db)
    latest_scan = db.scalar(
        select(Scan)
        .where(Scan.repository_id == repo.id, Scan.status == "completed")
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    if latest_scan is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Run a scan first.")

    token = _decrypt_or_none(user.encrypted_token)
    patches = _load_patches_for_repo(repo, latest_scan, token)
    chosen = [p for p in patches if not selected_files or p.file_path in selected_files]
    if not chosen:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No patches selected.")

    diff_bundle = "\n".join(p.diff_text for p in chosen)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", repo.full_name).strip("-") or "repo"
    return Response(
        content=diff_bundle,
        media_type="text/x-diff; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="pipeguard-fixes-{safe_name}.diff"',
        },
    )


@router.post("/repos/{repo_id}/create-pr", dependencies=[Depends(require_csrf)])
def create_pr_from_autofix(
    repo_id: int,
    request: Request,
    selected_files: list[str] = Form(default=[]),
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Create a Pull Request from a new branch pipeguard/fixes-<timestamp> after explicit click."""
    repo = _owned_repo(repo_id, user, db)
    csrf_token = get_or_create_csrf_token(request)

    if not user.has_write_scope:
        return RedirectResponse(
            url=f"/auth/enable-autofix?next_url=/repos/{repo.id}/autofix",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    latest_scan = db.scalar(
        select(Scan)
        .where(Scan.repository_id == repo.id, Scan.status == "completed")
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    if latest_scan is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Run a scan first.")

    token = _decrypt_or_none(user.encrypted_token) or ""
    if not token:
        return templates.TemplateResponse(
            request,
            "autofix.html",
            {
                "user": user,
                "csrf_token": csrf_token,
                "repo": repo,
                "scan": latest_scan,
                "patches": [],
                "error_message": (
                    "Your GitHub access token is missing or expired. "
                    "Please sign out and log in again."
                ),
                "offer_diff_download": False,
                "pr_url": None,
            },
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    patches = _load_patches_for_repo(repo, latest_scan, token)
    chosen = [p for p in patches if not selected_files or p.file_path in selected_files]
    if not chosen:
        return templates.TemplateResponse(
            request,
            "autofix.html",
            {
                "user": user,
                "csrf_token": csrf_token,
                "repo": repo,
                "scan": latest_scan,
                "patches": patches,
                "error_message": (
                    "Select at least one safe fix patch before creating a Pull Request."
                ),
                "offer_diff_download": False,
                "pr_url": None,
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    timestamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    branch_name = f"pipeguard/fixes-{timestamp}"
    settings = get_settings()
    all_rules = sorted({rid for p in chosen for rid in p.rule_ids})
    lesson_links = "\n".join(
        f"- [`{rid}`]({settings.BASE_URL}/academy/rules/{rid})" for rid in all_rules
    )

    pr_body = (
        "## PipeGuard Automated Security & Quality Fixes\n\n"
        "This Pull Request was generated by PipeGuard and **must be reviewed** before merging.\n"
        "No secrets were included in this PR, and the default branch was never modified.\n\n"
        "### Files Updated\n"
        + "\n".join(f"- `{p.file_path}` — {p.summary}" for p in chosen)
        + "\n\n### Learn More (PipeGuard Academy)\n"
        + lesson_links
        + "\n\nPlease review the diff and run your test suite before merging."
    )

    try:
        pr_data = create_autofix_pull_request(
            full_name=repo.full_name,
            base_branch=repo.default_branch,
            new_branch=branch_name,
            files={p.file_path: p.updated_content for p in chosen},
            commit_message=f"fix: apply {len(chosen)} PipeGuard safe security/hygiene fix(es)",
            pr_title=f"PipeGuard: {len(chosen)} safe security & quality fix(es)",
            pr_body=pr_body,
            access_token=token,
        )
    except GitHubPRError as exc:
        return templates.TemplateResponse(
            request,
            "autofix.html",
            {
                "user": user,
                "csrf_token": csrf_token,
                "repo": repo,
                "scan": latest_scan,
                "patches": patches,
                "error_message": exc.message,
                "offer_diff_download": exc.code
                in {
                    "no_write_access",
                    "rate_limited",
                    "conflict",
                    "branch_exists",
                    "network_error",
                },
                "pr_url": None,
            },
            status_code=exc.status_code,
        )

    return templates.TemplateResponse(
        request,
        "autofix.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "repo": repo,
            "scan": latest_scan,
            "patches": chosen,
            "error_message": None,
            "offer_diff_download": False,
            "pr_url": pr_data.get("html_url"),
        },
    )
