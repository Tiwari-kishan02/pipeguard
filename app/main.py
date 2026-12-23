"""FastAPI application entrypoint, middleware registration, and error handlers."""

from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from app.config import get_settings
from app.middleware import SecurityHeadersMiddleware
from app.routers import (
    academy,
    auth,
    autofix,
    badge,
    cron,
    demo,
    health,
    pages,
    repos,
    scans,
    webhooks,
)
from app.templating import templates

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _wants_json(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    path = request.url.path
    return (
        "application/json" in accept
        or path.startswith("/api/")
        or path.startswith("/webhooks/")
        or path.endswith(".json")
    )


def create_app() -> FastAPI:
    """Create and configure the PipeGuard FastAPI application."""
    settings = get_settings()

    application = FastAPI(
        title=settings.APP_NAME,
        description="Serverless CI/CD Security Scanner for GitHub Repositories",
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
    )

    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(
        SessionMiddleware,
        secret_key=settings.SECRET_KEY,
        session_cookie="pipeguard_session",
        same_site="lax",
        https_only=settings.is_production,
        max_age=60 * 60 * 24 * 7,
    )

    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    application.include_router(health.router)
    application.include_router(pages.router)
    application.include_router(auth.router)
    application.include_router(repos.router)
    application.include_router(badge.router)
    application.include_router(autofix.router)
    application.include_router(scans.router)
    application.include_router(academy.router)
    application.include_router(demo.router)
    application.include_router(webhooks.router)
    application.include_router(cron.router)

    @application.exception_handler(404)
    async def not_found_handler(request: Request, exc: StarletteHTTPException):
        """Render friendly dark-theme 404 page or JSON error for API routes."""
        if _wants_json(request):
            return JSONResponse(
                {"detail": exc.detail or "Not found."},
                status_code=status.HTTP_404_NOT_FOUND,
            )
        return templates.TemplateResponse(
            request,
            "errors/404.html",
            {"user": None, "csrf_token": ""},
            status_code=status.HTTP_404_NOT_FOUND,
        )

    @application.exception_handler(500)
    async def server_error_handler(request: Request, _exc: Exception):
        """Render friendly dark-theme 500 page without leaking stack traces."""
        if _wants_json(request):
            return JSONResponse(
                {"detail": "Internal server error."},
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        return templates.TemplateResponse(
            request,
            "errors/500.html",
            {"user": None, "csrf_token": ""},
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    return application


app = create_app()
