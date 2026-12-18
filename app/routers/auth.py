"""Authentication routes (GitHub OAuth login, callback, and logout)."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.user import User
from app.services.crypto import encrypt_token, get_or_create_csrf_token, require_csrf
from app.services.github import fetch_github_user, get_github_oauth

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/login")
async def login(request: Request):
    """Redirect the user to GitHub OAuth authorization screen."""
    settings = get_settings()
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub OAuth is not configured on this server.",
        )
    oauth = get_github_oauth()
    redirect_uri = f"{settings.BASE_URL}/auth/callback"
    return await oauth.github.authorize_redirect(request, redirect_uri)


@router.get("/callback")
async def auth_callback(request: Request, db: Session = Depends(get_db)):
    """Handle GitHub OAuth callback, encrypt token, upsert user, and set signed cookie."""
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
        )
        db.add(user)
    else:
        user.username = username
        user.avatar_url = avatar_url
        user.encrypted_token = encrypted

    db.commit()
    db.refresh(user)

    request.session.clear()
    request.session["user_id"] = user.id
    get_or_create_csrf_token(request)

    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/logout", dependencies=[Depends(require_csrf)])
async def logout(request: Request):
    """Clear the signed session cookie and redirect to the landing page."""
    request.session.clear()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
