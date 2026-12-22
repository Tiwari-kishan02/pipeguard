"""Safe autofix diff preview and explicit Pull Request creation routes."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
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
from app.services.github import create_autofix_pull_request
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
        token: str | None = None
        if user.encrypted_token:
            try:
                token = decrypt_token(user.encrypted_token)
            except ValueError:
                token = None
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
            "pr_url": None,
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

    token = decrypt_token(user.encrypted_token) if user.encrypted_token else ""
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing GitHub access token. Please sign in again.",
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
        "These low-risk static fixes were reviewed and explicitly requested via PipeGuard.\n"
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
    except Exception:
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
                    "GitHub rejected the Pull Request. Ensure you granted repository write scope "
                    "and have push permission to this repository."
                ),
                "pr_url": None,
            },
            status_code=status.HTTP_502_BAD_GATEWAY,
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
            "pr_url": pr_data.get("html_url"),
        },
    )
