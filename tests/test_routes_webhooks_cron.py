"""Integration tests for routes, rate limiter, exports, webhooks, and cron."""

import hashlib
import hmac
import json

from app.models import RateLimit, Repository, Scan, User
from app.scanners.runner import ScanExecutionResult
from app.schemas.scan import FindingItem, ScoreBreakdown
from app.services.crypto import encrypt_token
from app.services.rate_limiter import check_and_increment_rate_limit, hash_ip
from tests.conftest import set_session_cookie


def _fake_scan_result() -> ScanExecutionResult:
    findings = [
        FindingItem(
            scanner_type="secret",
            rule_id="aws-access-key-id",
            severity="critical",
            file_path="settings.py",
            line_number=12,
            masked_preview="AKIA****",
            description="Hardcoded AWS Access Key ID detected",
            fix_suggestion="Use IAM roles or env vars.",
        ),
        FindingItem(
            scanner_type="dockerfile",
            rule_id="dockerfile-root-user",
            severity="high",
            file_path="Dockerfile",
            line_number=1,
            masked_preview="No USER",
            description="Container runs as root",
            fix_suggestion="Add non-root USER.",
        ),
    ]
    return ScanExecutionResult(
        files_scanned=8,
        findings=findings,
        breakdown=ScoreBreakdown(
            score=70,
            grade="C",
            critical_count=1,
            high_count=1,
            medium_count=0,
            low_count=0,
        ),
    )


def test_rate_limiter_enforces_five_per_hour_and_hashes_ip(db_session):
    """Rate limiter allows 5 requests per hour per IP, blocks 6th, and stores SHA-256 hash."""
    raw_ip = "203.0.113.42"
    for expected_remaining in (4, 3, 2, 1, 0):
        allowed, remaining = check_and_increment_rate_limit(db_session, raw_ip)
        assert allowed is True
        assert remaining == expected_remaining

    allowed_6th, remaining_6th = check_and_increment_rate_limit(db_session, raw_ip)
    assert allowed_6th is False
    assert remaining_6th == 0

    stored = db_session.query(RateLimit).all()
    assert len(stored) == 1
    assert stored[0].ip_hash == hash_ip(raw_ip)
    assert raw_ip not in stored[0].ip_hash


def test_public_demo_scan_and_rate_limit_http_429(client, monkeypatch):
    """Public demo runs scan without login and returns 429 after 5 scans from same IP."""
    monkeypatch.setattr(
        "app.services.scan_service.run_repository_scan",
        lambda **_kwargs: _fake_scan_result(),
    )

    page = client.get("/demo")
    assert page.status_code == 200
    csrf = set_session_cookie(client, {"csrf_token": "demo-csrf-token-12345"})

    headers = {"X-Forwarded-For": "198.51.100.77"}
    for _ in range(5):
        resp = client.post(
            "/demo",
            data={"repo_url": "https://github.com/octocat/Hello-World", "csrf_token": csrf},
            headers=headers,
        )
        assert resp.status_code == 200
        assert "Grade C" in resp.text
        assert "AKIA****" in resp.text

    blocked = client.post(
        "/demo",
        data={"repo_url": "https://github.com/octocat/Hello-World", "csrf_token": csrf},
        headers=headers,
    )
    assert blocked.status_code == 429
    assert "rate limit reached" in blocked.text.lower()


def test_repo_scan_findings_filter_and_exports(client, db_session, monkeypatch):
    """Authenticated user can trigger synchronous scan, filter findings, and export JSON/HTML."""
    monkeypatch.setattr(
        "app.services.scan_service.run_repository_scan",
        lambda **_kwargs: _fake_scan_result(),
    )

    user = User(github_id=301, username="kishan", encrypted_token=encrypt_token("gho_tok"))
    db_session.add(user)
    db_session.flush()
    repo = Repository(user_id=user.id, full_name="kishan/demo-service")
    db_session.add(repo)
    db_session.commit()

    csrf = set_session_cookie(client, {"user_id": user.id, "csrf_token": "user-csrf-12345678"})

    scan_resp = client.post(
        f"/repos/{repo.id}/scan",
        headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
    )
    assert scan_resp.status_code == 200
    assert scan_resp.headers["HX-Redirect"] == f"/repos/{repo.id}"

    repo_page = client.get(f"/repos/{repo.id}")
    assert repo_page.status_code == 200
    assert "Grade C" in repo_page.text

    scan = db_session.query(Scan).filter(Scan.repository_id == repo.id).one()

    filtered = client.get(f"/scans/{scan.id}/findings?severity=critical")
    assert filtered.status_code == 200
    assert "aws-access-key-id" in filtered.text
    assert "dockerfile-root-user" not in filtered.text

    export_json = client.get(f"/scans/{scan.id}/export.json")
    assert export_json.status_code == 200
    data = export_json.json()
    assert data["scan"]["score"] == 70
    assert len(data["findings"]) == 2

    report_html = client.get(f"/scans/{scan.id}/report")
    assert report_html.status_code == 200
    assert "PipeGuard Security Audit Report" in report_html.text


def test_webhook_signature_verification_and_queuing(client, db_session):
    """GitHub webhook verifies HMAC-SHA256 signature and queues scan on push."""
    user = User(github_id=401, username="wh_owner")
    db_session.add(user)
    db_session.flush()
    repo = Repository(user_id=user.id, full_name="wh_owner/api")
    db_session.add(repo)
    db_session.commit()

    payload_bytes = json.dumps(
        {
            "after": "abcdef1234567890",
            "repository": {"full_name": "wh_owner/api"},
        }
    ).encode("utf-8")

    # Invalid signature rejected
    bad_resp = client.post(
        "/webhooks/github",
        content=payload_bytes,
        headers={
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": "sha256=deadbeef",
            "Content-Type": "application/json",
        },
    )
    assert bad_resp.status_code == 401

    # Valid signature queues scan
    sig = "sha256=" + hmac.new(b"test-webhook-secret", payload_bytes, hashlib.sha256).hexdigest()
    good_resp = client.post(
        "/webhooks/github",
        content=payload_bytes,
        headers={
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        },
    )
    assert good_resp.status_code == 200
    assert good_resp.json()["queued_count"] == 1

    queued_scan = db_session.query(Scan).filter(Scan.repository_id == repo.id).one()
    assert queued_scan.status == "queued"
    assert queued_scan.trigger == "webhook"
    assert queued_scan.commit_sha == "abcdef1234567890"


def test_cron_run_queued_auth_and_execution(client, db_session, monkeypatch):
    """Cron endpoint requires CRON_SECRET bearer token and processes queued scans."""
    monkeypatch.setattr(
        "app.services.scan_service.run_repository_scan",
        lambda **_kwargs: _fake_scan_result(),
    )

    user = User(github_id=501, username="cron_user")
    db_session.add(user)
    db_session.flush()
    repo = Repository(user_id=user.id, full_name="cron_user/svc")
    db_session.add(repo)
    db_session.flush()
    scan = Scan(repository_id=repo.id, status="queued", trigger="webhook")
    db_session.add(scan)
    db_session.commit()

    unauth = client.get("/api/cron/run-queued")
    assert unauth.status_code == 401

    wrong = client.get("/api/cron/run-queued", headers={"Authorization": "Bearer wrong"})
    assert wrong.status_code == 401

    ok = client.get("/api/cron/run-queued", headers={"Authorization": "Bearer test-cron-secret"})
    assert ok.status_code == 200
    assert ok.json()["processed"] == 1

    db_session.refresh(scan)
    assert scan.status == "completed"
    assert scan.score == 70


def test_health_how_it_works_and_404_pages(client):
    """Health check is DB-independent; architecture and custom 404 pages render properly."""
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    how = client.get("/how-it-works")
    assert how.status_code == 200
    assert "mermaid" in how.text.lower()

    not_found = client.get("/nonexistent-route")
    assert not_found.status_code == 404
    assert "HTTP 404" in not_found.text

    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200

    landing = client.get("/")
    assert landing.status_code == 200
    assert "https://github.com/Tiwari-kishan02/pipeguard" in landing.text

    from api.index import app as vercel_app

    assert vercel_app.title == "PipeGuard"


def test_diagnostics_endpoint_auth_and_safe_output(client):
    """Diagnostics requires CRON_SECRET and returns booleans and names without secret values."""
    unauth = client.get("/api/diagnostics")
    assert unauth.status_code == 401

    wrong = client.get("/api/diagnostics", headers={"Authorization": "Bearer wrong-secret"})
    assert wrong.status_code == 401

    ok = client.get("/api/diagnostics", headers={"Authorization": "Bearer test-cron-secret"})
    assert ok.status_code == 200
    payload = ok.json()
    assert isinstance(payload["config_valid"], bool)
    assert isinstance(payload["database_reachable"], bool)
    assert isinstance(payload["migrations_at_head"], bool)
    assert payload["templates_found"] is True
    assert payload["static_found"] is True
    assert payload["rules_found"] is True
    assert isinstance(payload["python_version"], str)
    raw_text = ok.text
    assert "test-cron-secret" not in raw_text
    assert "test-webhook-secret" not in raw_text
    assert "test-secret-key" not in raw_text


def test_api_index_fallback_app_exposes_safe_diagnostics(monkeypatch):
    """Startup fallback app names affected env var without leaking its value."""
    from fastapi.testclient import TestClient

    from api.index import _build_fallback_app

    secret_val = "super-sensitive-never-print-this-123"
    monkeypatch.setenv("CRON_SECRET", "diag-cron-token")
    monkeypatch.setenv("FERNET_KEY", secret_val)

    fb = _build_fallback_app(ValueError("Invalid production configuration: FERNET_KEY invalid."))
    fb_client = TestClient(fb)

    health = fb_client.get("/health")
    assert health.status_code == 503
    assert "FERNET_KEY" in health.json()["affected_vars"]
    assert secret_val not in health.text

    assert fb_client.get("/api/diagnostics").status_code == 401
    diag = fb_client.get("/api/diagnostics", headers={"Authorization": "Bearer diag-cron-token"})
    assert diag.status_code == 200
    assert diag.json()["config_valid"] is False
    assert "FERNET_KEY" in diag.json()["affected_vars"]
    assert secret_val not in diag.text


def test_queued_and_failed_scan_findings_empty_states(client, db_session):
    """Queued and failed scans must not display a misleading 'passed cleanly' message."""
    user = User(github_id=601, username="state_user")
    db_session.add(user)
    db_session.flush()
    repo = Repository(user_id=user.id, full_name="state_user/app")
    db_session.add(repo)
    db_session.flush()
    queued = Scan(repository_id=repo.id, status="queued", trigger="webhook")
    failed = Scan(
        repository_id=repo.id,
        status="failed",
        trigger="manual",
        error_message="Archive exceeded limit.",
    )
    db_session.add_all([queued, failed])
    db_session.commit()

    set_session_cookie(client, {"user_id": user.id, "csrf_token": "state-csrf-12345678"})

    q_html = client.get(f"/scans/{queued.id}/findings")
    assert q_html.status_code == 200
    assert "Scan is queued" in q_html.text
    assert "passed cleanly" not in q_html.text

    f_html = client.get(f"/scans/{failed.id}/findings")
    assert f_html.status_code == 200
    assert "last scan failed" in f_html.text.lower()
    assert "Archive exceeded limit." in f_html.text
    assert "passed cleanly" not in f_html.text
