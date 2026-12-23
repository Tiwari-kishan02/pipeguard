"""Application configuration loaded strictly from environment variables."""

import os
from functools import lru_cache

from cryptography.fernet import Fernet
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_SECRET_KEYS = frozenset(
    {
        "",
        "dev-insecure-secret-key-replace-in-prod",
        "change-me-in-production-to-a-long-random-secret",
    }
)

REQUIRED_ENV_VARS = (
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


class Settings(BaseSettings):
    """Runtime settings for PipeGuard."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "PipeGuard"
    ENVIRONMENT: str = "development"
    BASE_URL: str = "http://localhost:8000"

    DATABASE_URL: str = "sqlite:///./pipeguard_dev.db"

    GITHUB_CLIENT_ID: str = ""
    GITHUB_CLIENT_SECRET: str = ""

    SECRET_KEY: str = "dev-insecure-secret-key-replace-in-prod"
    FERNET_KEY: str = ""
    WEBHOOK_SECRET: str = ""
    CRON_SECRET: str = ""
    ANTHROPIC_API_KEY: str = ""

    # Hard serverless scan limits (must finish under 30s)
    MAX_ZIP_BYTES: int = 25 * 1024 * 1024  # 25 MB
    MAX_FILES_SCANNED: int = 1500
    MAX_FILE_BYTES: int = 500 * 1024  # 500 KB
    HTTP_TIMEOUT_SECONDS: float = 12.0
    OSV_TIMEOUT_SECONDS: float = 8.0

    # Public demo rate limit
    DEMO_RATE_LIMIT_COUNT: int = 5
    DEMO_RATE_LIMIT_WINDOW_SECONDS: int = 3600

    @field_validator("ENVIRONMENT")
    @classmethod
    def normalize_environment(cls, v: str) -> str:
        """Trim surrounding whitespace from ENVIRONMENT."""
        return v.strip()

    @field_validator("BASE_URL")
    @classmethod
    def strip_trailing_slash(cls, v: str) -> str:
        """Normalize BASE_URL without whitespace or trailing slash."""
        return v.strip().rstrip("/")

    @field_validator("DATABASE_URL")
    @classmethod
    def normalize_database_url(cls, v: str) -> str:
        """Convert legacy postgres:// schemes to postgresql:// for SQLAlchemy 2.0."""
        cleaned = v.strip()
        if cleaned.startswith("postgres://"):
            return "postgresql://" + cleaned[len("postgres://") :]
        return cleaned

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        """Refuse to start in production with missing or default SECRET_KEY / FERNET_KEY."""
        if self.is_production:
            secret = self.SECRET_KEY.strip()
            if secret in _INSECURE_SECRET_KEYS or len(secret) < 16:
                raise ValueError(
                    "Invalid production configuration: SECRET_KEY must be set to a strong "
                    "random value (at least 16 non-default characters)."
                )
            fernet_val = self.FERNET_KEY.strip()
            if not fernet_val or fernet_val.startswith("generate-a-valid"):
                raise ValueError(
                    "Invalid production configuration: FERNET_KEY must be set to a valid "
                    "32-byte URL-safe base64 Fernet key."
                )
            try:
                Fernet(fernet_val.encode("utf-8"))
            except Exception as exc:
                raise ValueError(
                    "Invalid production configuration: FERNET_KEY is not a valid "
                    "32-byte URL-safe base64 key."
                ) from exc
            if self.BASE_URL and not self.BASE_URL.startswith(("https://", "http://")):
                raise ValueError(
                    "Invalid production configuration: BASE_URL must start with https://."
                )
        return self

    @property
    def is_production(self) -> bool:
        """Return True when running in production mode."""
        return self.ENVIRONMENT.lower() == "production"

    @property
    def is_sqlite(self) -> bool:
        """Return True when using SQLite for local dev or tests."""
        return self.DATABASE_URL.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()


def diagnose_config(settings: Settings | None = None) -> tuple[bool, list[str], dict[str, bool]]:
    """Inspect configuration without ever exposing secret values.

    Returns ``(config_valid, issue_codes, env_vars_present)``.
    """
    issues: list[str] = []
    present: dict[str, bool] = {
        name: bool(os.environ.get(name, "").strip()) for name in REQUIRED_ENV_VARS
    }

    if settings is None:
        try:
            settings = get_settings()
        except Exception:
            issues.append("SETTINGS:validation_failed")
            return False, issues, present

    db_url = settings.DATABASE_URL.strip()
    if not db_url:
        issues.append("DATABASE_URL:empty")
    elif not (db_url.startswith("postgresql") or db_url.startswith("sqlite")):
        issues.append("DATABASE_URL:unsupported_scheme")
    if "channel_binding" in db_url.lower():
        issues.append("DATABASE_URL:contains_channel_binding")
    if "<" in db_url or ">" in db_url:
        issues.append("DATABASE_URL:contains_angle_brackets")

    secret = settings.SECRET_KEY.strip()
    if settings.is_production and (secret in _INSECURE_SECRET_KEYS or len(secret) < 16):
        issues.append("SECRET_KEY:insecure_or_missing")

    fernet_val = settings.FERNET_KEY.strip()
    if settings.is_production:
        if not fernet_val:
            issues.append("FERNET_KEY:missing")
        else:
            try:
                Fernet(fernet_val.encode("utf-8"))
            except Exception:
                issues.append("FERNET_KEY:invalid_format")

    if not settings.BASE_URL.startswith(("https://", "http://")):
        issues.append("BASE_URL:invalid_scheme")

    if settings.is_production:
        for name in ("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "WEBHOOK_SECRET", "CRON_SECRET"):
            val = getattr(settings, name, "").strip()
            if not val:
                issues.append(f"{name}:missing")

    return len(issues) == 0, issues, present
