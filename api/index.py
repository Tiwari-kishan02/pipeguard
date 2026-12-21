"""Vercel serverless entrypoint exposing the FastAPI ASGI application."""

import hmac
import logging
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

logger = logging.getLogger("pipeguard.startup")

_KNOWN_ENV_NAMES = (
    "DATABASE_URL",
    "GITHUB_CLIENT_ID",
    "GITHUB_CLIENT_SECRET",
    "SECRET_KEY",
    "FERNET_KEY",
    "WEBHOOK_SECRET",
    "CRON_SECRET",
    "BASE_URL",
    "ENVIRONMENT",
)


def _extract_safe_startup_reason(exc: Exception) -> tuple[str, list[str]]:
    """Return (exception_type, affected_var_names) without ever leaking secret values."""
    msg = str(exc)
    affected = [name for name in _KNOWN_ENV_NAMES if name in msg]
    return type(exc).__name__, affected


def _build_fallback_app(exc: Exception):
    """Build a minimal ASGI fallback so startup failures remain diagnosable without secrets."""
    from fastapi import FastAPI, Header, HTTPException, status
    from fastapi.responses import JSONResponse

    exc_type, affected_vars = _extract_safe_startup_reason(exc)
    logger.error(
        "PipeGuard startup failed: check=app_import error_type=%s affected_vars=%s",
        exc_type,
        affected_vars,
    )

    fallback = FastAPI(title="PipeGuard (Startup Error)")

    @fallback.get("/health")
    def fallback_health():
        return JSONResponse(
            {"status": "startup_error", "error_type": exc_type, "affected_vars": affected_vars},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    @fallback.get("/api/diagnostics")
    def fallback_diagnostics(authorization: str | None = Header(default=None)):
        cron_secret = os.environ.get("CRON_SECRET", "")
        if not cron_secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="CRON_SECRET is not configured.",
            )
        prefix = "Bearer "
        token = (
            authorization[len(prefix) :].strip()
            if authorization and authorization.startswith(prefix)
            else ""
        )
        if not token or not hmac.compare_digest(token, cron_secret):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized diagnostics request.",
            )
        app_dir = ROOT_DIR / "app"
        return {
            "config_valid": False,
            "startup_error_type": exc_type,
            "affected_vars": affected_vars,
            "env_vars_present": {n: bool(os.environ.get(n, "").strip()) for n in _KNOWN_ENV_NAMES},
            "database_reachable": False,
            "migrations_at_head": False,
            "templates_found": (app_dir / "templates" / "base.html").is_file(),
            "static_found": (app_dir / "static" / "styles.css").is_file(),
            "rules_found": (app_dir / "rules" / "secret_rules.json").is_file(),
            "python_version": sys.version.split()[0],
        }

    return fallback


try:
    from app.main import app
except Exception as startup_exc:  # pragma: no cover - defensive Vercel cold-start guard
    app = _build_fallback_app(startup_exc)
