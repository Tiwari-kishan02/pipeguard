"""Authentication routes (GitHub OAuth minimal read login, opt-in write scope, and logout)."""

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.lesson_progress import LessonProgress
from app.models.user import User
from app.services.auth import require_current_user
from app.services.crypto import encrypt_token, get_or_create_csrf_token, require_csrf
from app.services.github import fetch_github_user, get_github_oauth
from app.templating import templates

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/login")
async def login(request: Request):
    """Redirect to GitHub OAuth with minimal read-only scope for scanning."""
    settings = get_settings()
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub OAuth is not configured on this server.",
        )
    request.session["requested_write_scope"] = False
    oauth = get_github_oauth(scope="read:user")
    redirect_uri = f"{settings.BASE_URL}/auth/callback"
    return await oauth.github.authorize_redirect(request, redirect_uri)


@router.get("/enable-autofix", response_class=HTMLResponse)
def enable_autofix_page(
    request: Request,
    next_url: str = "/dashboard",
    user: User = Depends(require_current_user),
):
    """Explain write scope clearly before requesting public_repo or repo permission."""
    csrf_token = get_or_create_csrf_token(request)
    safe_next = (
        next_url if next_url.startswith("/") and not next_url.startswith("//") else "/dashboard"
    )
    return templates.TemplateResponse(
        request,
        "enable_autofix.html",
        {"user": user, "csrf_token": csrf_token, "next_url": safe_next},
    )


@router.post("/enable-autofix", dependencies=[Depends(require_csrf)])
async def enable_autofix_redirect(
    request: Request,
    scope_type: str = Form("public_repo"),
    next_url: str = Form("/dashboard"),
    _user: User = Depends(require_current_user),
):
    """Redirect to GitHub OAuth requesting explicit PR-creation scope."""
    settings = get_settings()
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub OAuth is not configured on this server.",
        )
    chosen_scope = "read:user repo" if scope_type == "repo" else "read:user public_repo"
    safe_next = (
        next_url if next_url.startswith("/") and not next_url.startswith("//") else "/dashboard"
    )
    request.session["requested_write_scope"] = True
    request.session["post_auth_next"] = safe_next
    oauth = get_github_oauth(scope=chosen_scope)
    redirect_uri = f"{settings.BASE_URL}/auth/callback"
    return await oauth.github.authorize_redirect(request, redirect_uri)


@router.get("/callback")
async def auth_callback(request: Request, db: Session = Depends(get_db)):
    """Handle GitHub OAuth callback, encrypt token, upsert user, and set signed cookie."""
    requested_write = bool(request.session.get("requested_write_scope", False))
    raw_next = str(request.session.get("post_auth_next", "/dashboard"))
    safe_next = (
        raw_next if raw_next.startswith("/") and not raw_next.startswith("//") else "/dashboard"
    )

    oauth = get_github_oauth()
    try:
        token_data = await oauth.github.authorize_access_token(request)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="GitHub OAuth authorization failed or expired.",
        ) from exc

    access_token = token_data.get("access_token")
    if not access_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="GitHub did not return an access token.",
        )

    token_scope = str(token_data.get("scope", ""))
    has_write = (
        requested_write
        or ("public_repo" in token_scope)
        or ("repo" in [s.strip() for s in token_scope.split(",")])
    )

    gh_user = await fetch_github_user(access_token)
    github_id = int(gh_user["id"])
    username = str(gh_user["login"])
    avatar_url = gh_user.get("avatar_url")
    encrypted = encrypt_token(access_token)

    user = db.scalar(select(User).where(User.github_id == github_id))
    if user is None:
        user = User(
            github_id=github_id,
            username=username,
            avatar_url=avatar_url,
            encrypted_token=encrypted,
            has_write_scope=has_write,
        )
        db.add(user)
    else:
        user.username = username
        user.avatar_url = avatar_url
        user.encrypted_token = encrypted
        if has_write:
            user.has_write_scope = True

    db.commit()
    db.refresh(user)

    request.session.clear()
    request.session["user_id"] = user.id
    get_or_create_csrf_token(request)

    return RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/logout", dependencies=[Depends(require_csrf)])
async def logout(request: Request):
    """Clear the signed session cookie and redirect to the landing page."""
    request.session.clear()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/delete-account", dependencies=[Depends(require_csrf)])
def delete_account(
    request: Request,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Disconnect GitHub and permanently delete the user's account, projects, and findings."""
    db.execute(delete(LessonProgress).where(LessonProgress.user_id == user.id))
    db.delete(user)
    db.commit()
    request.session.clear()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
