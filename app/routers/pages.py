"""Public marketing and architecture documentation routes."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from app.models.user import User
from app.services.auth import get_current_user_optional
from app.services.crypto import get_or_create_csrf_token
from app.templating import templates

router = APIRouter(tags=["pages"])


@router.get("/", response_class=HTMLResponse)
def landing_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Render PipeGuard landing page."""
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "landing.html",
        {
            "user": user,
            "csrf_token": csrf_token,
        },
    )


@router.get("/how-it-works", response_class=HTMLResponse)
def how_it_works_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Render architecture and security design explanation page with Mermaid diagram."""
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "how_it_works.html",
        {
            "user": user,
            "csrf_token": csrf_token,
        },
    )
