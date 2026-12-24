"""Health check and protected serverless diagnostics endpoints."""

import sys
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException, status
from sqlalchemy import text

from app.config import diagnose_config, get_settings
from app.database import get_engine
from app.services.crypto import verify_bearer_secret

router = APIRouter(tags=["health"])

_APP_DIR = Path(__file__).resolve().parent.parent
EXPECTED_ALEMBIC_HEAD = "0003_batch3_status_and_badge"


@router.get("/health")
def health_check() -> dict[str, str]:
    """Return 200 whenever the FastAPI app starts (independent of database state)."""
    return {"status": "ok"}


@router.get("/api/diagnostics")
def diagnostics(authorization: str | None = Header(default=None)) -> dict[str, object]:
    """Protected diagnostic report returning booleans and names only (no secret values)."""
    settings = get_settings()
    if not settings.CRON_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CRON_SECRET is not configured.",
        )

    if not verify_bearer_secret(authorization, settings.CRON_SECRET):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized diagnostics request.",
        )

    config_valid, config_issues, env_vars_present = diagnose_config(settings)

    database_reachable = False
    database_error: str | None = None
    alembic_current: str | None = None
    migrations_at_head = False

    try:
        eng = get_engine()
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
            database_reachable = True
            try:
                version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
                alembic_current = str(version) if version is not None else None
                migrations_at_head = alembic_current == EXPECTED_ALEMBIC_HEAD
            except Exception as mig_exc:
                alembic_current = None
                database_error = f"migration_check:{type(mig_exc).__name__}"
    except Exception as exc:
        msg = str(exc).lower()
        if "password authentication failed" in msg:
            database_error = "auth_failed"
        elif "no module named" in msg:
            database_error = "missing_driver"
        elif "timeout" in msg:
            database_error = "timeout"
        else:
            database_error = type(exc).__name__

    templates_dir = _APP_DIR / "templates"
    static_dir = _APP_DIR / "static"
    rules_path = _APP_DIR / "rules" / "secret_rules.json"

    return {
        "config_valid": config_valid,
        "config_issues": config_issues,
        "env_vars_present": env_vars_present,
        "database_reachable": database_reachable,
        "database_error": database_error,
        "migrations_at_head": migrations_at_head,
        "alembic_current": alembic_current,
        "alembic_head": EXPECTED_ALEMBIC_HEAD,
        "templates_found": templates_dir.is_dir() and (templates_dir / "base.html").is_file(),
        "static_found": static_dir.is_dir() and (static_dir / "styles.css").is_file(),
        "rules_found": rules_path.is_file(),
        "python_version": sys.version.split()[0],
    }
