"""Tests for encryption, security headers, URL validation, auth guards, and CSRF."""

import pytest
from pydantic import ValidationError

from app.models import Finding, Repository, Scan, User
from app.schemas.scan import GitHubRepoValidator
from app.services.crypto import decrypt_token, encrypt_token
from tests.conftest import set_session_cookie


def test_fernet_token_encryption_roundtrip():
    """GitHub access tokens are encrypted with Fernet and roundtrip cleanly."""
    raw = "gho_exampletoken1234567890"
    encrypted = encrypt_token(raw)
    assert encrypted != raw
    assert decrypt_token(encrypted) == raw


def test_security_headers_present_on_responses(client):
    """CSP, X-Frame-Options, nosniff, and Referrer-Policy headers are set."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Content-Security-Policy" in resp.headers
    assert "https://cdn.tailwindcss.com" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


@pytest.mark.parametrize(
    "valid_input,expected",
    [
        ("https://github.com/octocat/Hello-World", "octocat/Hello-World"),
        ("https://github.com/octocat/hello.git", "octocat/hello"),
        ("octocat/Hello-World", "octocat/Hello-World"),
    ],
)
def test_github_url_validator_accepts_valid(valid_input, expected):
    """Valid github.com URLs and owner/repo slugs normalize properly."""
    assert GitHubRepoValidator(repo_url=valid_input).repo_url == expected


@pytest.mark.parametrize(
    "bad_input",
    [
        "http://github.com/octocat/repo",
        "https://gitlab.com/octocat/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://user:pass@github.com/octocat/repo",
        "https://github.com/octocat/repo?foo=bar",
        "https://github.com/octocat",
        "../etc/passwd",
    ],
)
def test_github_url_validator_rejects_unsafe_inputs(bad_input):
    """Non-github.com, http://, credentials, query strings, and traversal are rejected."""
    with pytest.raises(ValidationError):
        GitHubRepoValidator(repo_url=bad_input)


def test_auth_guards_block_unauthenticated_access(client):
    """Protected routes redirect browser GETs and return 401 for HTMX/POST."""
    dash_html = client.get("/dashboard", headers={"Accept": "text/html"}, follow_redirects=False)
    assert dash_html.status_code == 303
    assert dash_html.headers["location"] == "/"

    dash_htmx = client.get("/dashboard", headers={"HX-Request": "true"})
    assert dash_htmx.status_code == 401

    csrf = set_session_cookie(client, {"csrf_token": "csrf-tok-1234567890"})
    scan_post = client.post("/repos/1/scan", headers={"X-CSRF-Token": csrf})
    assert scan_post.status_code == 401


def test_csrf_protection_enforced_on_state_changing_routes(client, db_session):
    """POST routes reject missing/mismatched CSRF tokens with 403."""
    user = User(github_id=101, username="alice", encrypted_token=encrypt_token("tok"))
    db_session.add(user)
    db_session.commit()

    csrf = set_session_cookie(client, {"user_id": user.id, "csrf_token": "valid-csrf-token-12345"})

    missing = client.post("/auth/logout")
    assert missing.status_code == 403

    bad = client.post("/auth/logout", data={"csrf_token": "wrong-token"})
    assert bad.status_code == 403

    ok = client.post("/auth/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert ok.status_code == 303


def test_authorization_prevents_cross_user_repo_and_scan_access(client, db_session):
    """User B cannot view, scan, or export User A's connected repository or scans."""
    alice = User(github_id=201, username="alice")
    bob = User(github_id=202, username="bob")
    db_session.add_all([alice, bob])
    db_session.flush()

    repo = Repository(user_id=alice.id, full_name="alice/private-app", is_private=True)
    db_session.add(repo)
    db_session.flush()

    scan = Scan(repository_id=repo.id, status="completed", trigger="manual", score=90, grade="A")
    db_session.add(scan)
    db_session.flush()
    db_session.add(
        Finding(
            scan_id=scan.id,
            scanner_type="dockerfile",
            rule_id="dockerfile-missing-healthcheck",
            severity="low",
            file_path="Dockerfile",
            line_number=1,
            description="Missing HEALTHCHECK",
            fix_suggestion="Add HEALTHCHECK",
        )
    )
    db_session.commit()

    csrf = set_session_cookie(client, {"user_id": bob.id, "csrf_token": "bob-csrf-token-12345"})

    assert client.get(f"/repos/{repo.id}").status_code == 403
    assert client.post(f"/repos/{repo.id}/scan", headers={"X-CSRF-Token": csrf}).status_code == 403
    assert client.get(f"/scans/{scan.id}/export.json").status_code == 403
    assert client.get(f"/scans/{scan.id}/report").status_code == 403


def test_production_config_requires_strong_secrets():
    """Settings refuses to initialize in production with default/empty SECRET_KEY or FERNET_KEY."""
    from cryptography.fernet import Fernet

    from app.config import Settings

    valid_fernet = Fernet.generate_key().decode()

    with pytest.raises(ValidationError, match="SECRET_KEY"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            SECRET_KEY="",
            FERNET_KEY=valid_fernet,
        )

    with pytest.raises(ValidationError, match="SECRET_KEY"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            SECRET_KEY="dev-insecure-secret-key-replace-in-prod",
            FERNET_KEY=valid_fernet,
        )

    with pytest.raises(ValidationError, match="FERNET_KEY"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            SECRET_KEY="a-very-strong-production-secret-key",
            FERNET_KEY="",
        )

    prod = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        SECRET_KEY="a-very-strong-production-secret-key",
        FERNET_KEY=valid_fernet,
    )
    assert prod.is_production is True


def test_neon_postgresql_url_normalization_and_nullpool():
    """Neon postgres:// URLs normalize to postgresql:// and use NullPool + pool_pre_ping."""
    from sqlalchemy.pool import NullPool

    from app.config import Settings
    from app.database import create_db_engine

    s = Settings(
        _env_file=None,
        DATABASE_URL="postgres://user:pass@ep-cool-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require",
    )
    assert s.DATABASE_URL.startswith("postgresql://")

    eng = create_db_engine("postgres://user:pass@ep-cool-pooler.us-east-2.aws.neon.tech/neondb")
    try:
        assert isinstance(eng.pool, NullPool)
        assert eng.pool._pre_ping is True
    finally:
        eng.dispose()
