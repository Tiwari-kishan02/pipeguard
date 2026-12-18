"""Pytest fixtures for PipeGuard."""

import base64
import json
import os
from collections.abc import Generator
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

# Set deterministic test configuration before importing app modules
TEST_FERNET_KEY = Fernet.generate_key().decode()
os.environ["ENVIRONMENT"] = "test"
os.environ["SECRET_KEY"] = "test-session-secret-key-at-least-32-chars"
os.environ["FERNET_KEY"] = TEST_FERNET_KEY
os.environ["WEBHOOK_SECRET"] = "test-webhook-secret"
os.environ["CRON_SECRET"] = "test-cron-secret"
os.environ["GITHUB_CLIENT_ID"] = "test-client-id"
os.environ["GITHUB_CLIENT_SECRET"] = "test-client-secret"
os.environ["BASE_URL"] = "http://testserver"

from app.config import get_settings  # noqa: E402
from app.database import Base, get_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Finding, RateLimit, Repository, Scan, User  # noqa: E402, F401


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    """Provide an isolated SQLite database session per test."""
    db_file = tmp_path / "test_pipeguard.db"
    db_url = f"sqlite:///{db_file}"
    os.environ["DATABASE_URL"] = db_url
    get_settings.cache_clear()

    engine = create_engine(
        db_url,
        poolclass=NullPool,
        pool_pre_ping=True,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient backed by the isolated test DB session."""
    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def set_session_cookie(client: TestClient, session_data: dict) -> str:
    """Create and attach a signed Starlette SessionMiddleware cookie for tests."""
    settings = get_settings()
    signer = TimestampSigner(settings.SECRET_KEY)
    encoded = base64.b64encode(json.dumps(session_data).encode("utf-8"))
    cookie_val = signer.sign(encoded).decode("utf-8")
    client.cookies.set("pipeguard_session", cookie_val)
    return str(session_data.get("csrf_token", ""))
