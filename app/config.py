"""Application configuration loaded strictly from environment variables."""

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

    # Hard serverless scan limits (must finish under 30s)
    MAX_ZIP_BYTES: int = 25 * 1024 * 1024  # 25 MB
    MAX_FILES_SCANNED: int = 1500
    MAX_FILE_BYTES: int = 500 * 1024  # 500 KB
    HTTP_TIMEOUT_SECONDS: float = 12.0
    OSV_TIMEOUT_SECONDS: float = 8.0

    # Public demo rate limit
    DEMO_RATE_LIMIT_COUNT: int = 5
    DEMO_RATE_LIMIT_WINDOW_SECONDS: int = 3600

    @field_validator("BASE_URL")
    @classmethod
    def strip_trailing_slash(cls, v: str) -> str:
        """Normalize BASE_URL without a trailing slash."""
        return v.rstrip("/")

    @field_validator("DATABASE_URL")
    @classmethod
    def normalize_database_url(cls, v: str) -> str:
        """Convert legacy postgres:// schemes to postgresql:// for SQLAlchemy 2.0."""
        if v.startswith("postgres://"):
            return "postgresql://" + v[len("postgres://") :]
        return v

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        """Refuse to start in production with missing or default SECRET_KEY / FERNET_KEY."""
        if self.is_production:
            secret = self.SECRET_KEY.strip()
            if secret in _INSECURE_SECRET_KEYS or len(secret) < 16:
                raise ValueError("SECRET_KEY must be set to a strong random value in production.")
            fernet_val = self.FERNET_KEY.strip()
            if not fernet_val or fernet_val.startswith("generate-a-valid"):
                raise ValueError("FERNET_KEY must be set to a valid Fernet key in production.")
            try:
                Fernet(fernet_val.encode("utf-8"))
            except Exception as exc:
                raise ValueError("FERNET_KEY is not a valid 32-byte URL-safe base64 key.") from exc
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
