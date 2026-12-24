"""Batch 4 tests: privacy/terms, deletion, reliability, SEO, AI gate, and security review."""

import io
import zipfile

import httpx

from app.models import Finding, LessonProgress, Repository, Scan, User
from app.scanners.dependencies import PackageDependency, scan_dependencies_with_osv
from app.scanners.zip_fetcher import extract_zip_safely
from app.services.ai_mentor import explain_finding_with_ai, is_ai_enabled
from app.services.crypto import decrypt_token, encrypt_token
from tests.conftest import set_session_cookie


def test_privacy_terms_demo_notice_and_seo(client):
    priv = client.get("/privacy")
    assert priv.status_code == 200
    assert "What we store" in priv.text
    assert "What we NEVER store" in priv.text
    assert "github.com/settings/applications" in priv.text

    terms = client.get("/terms")
    assert terms.status_code == 200
    assert "Scan only code you own or have explicit permission to scan" in terms.text

    demo = client.get("/demo")
    assert demo.status_code == 200
    assert "scan only public repositories you own or have permission to scan" in demo.text
    assert "/privacy" in demo.text
    assert "/terms" in demo.text

    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    assert "Allow: /academy" in robots.text
    assert "Disallow: /dashboard" in robots.text
    assert "Disallow: /repos/" in robots.text
    assert "Sitemap:" in robots.text

    sitemap = client.get("/sitemap.xml")
    assert sitemap.status_code == 200
    assert "application/xml" in sitemap.headers["content-type"]
    assert "/academy/rules/python-sql-injection" in sitemap.text
    assert "/dashboard" not in sitemap.text


def test_security_headers_and_noindex_on_private_pages(client, db_session):
    landing = client.get("/")
    assert landing.status_code == 200
    assert "Content-Security-Policy" in landing.headers
    assert landing.headers.get("X-Content-Type-Options") == "nosniff"
    assert landing.headers.get("X-Frame-Options") == "DENY"

    user = User(github_id=980, username="sec_u", encrypted_token=encrypt_token("secret-gh-tok"))
    db_session.add(user)
    db_session.flush()
    repo = Repository(user_id=user.id, full_name="sec_u/proj")
    db_session.add(repo)
    db_session.commit()

    set_session_cookie(client, {"user_id": user.id, "csrf_token": "sec-csrf-token-123456"})
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert 'content="noindex,nofollow"' in dash.text
    assert "Disconnect GitHub &amp; Delete My Data" in dash.text

    repo_page = client.get(f"/repos/{repo.id}")
    assert repo_page.status_code == 200
    assert 'content="noindex,nofollow"' in repo_page.text
    assert "Delete Project" in repo_page.text


def test_delete_project_and_delete_account_and_authz(client, db_session):
    u1 = User(github_id=981, username="del_owner", encrypted_token=encrypt_token("tok1"))
    u2 = User(github_id=982, username="del_other", encrypted_token=encrypt_token("tok2"))
    db_session.add_all([u1, u2])
    db_session.flush()
    repo = Repository(user_id=u1.id, full_name="del_owner/app")
    db_session.add(repo)
    db_session.flush()
    scan = Scan(repository_id=repo.id, status="completed", trigger="manual", score=80, grade="B")
    db_session.add(scan)
    db_session.flush()
    db_session.add(
        Finding(
            scan_id=scan.id,
            scanner_type="secrets",
            rule_id="generic",
            severity="high",
            file_path="a.py",
            description="d",
            fix_suggestion="f",
        )
    )
    db_session.add(LessonProgress(user_id=u1.id, rule_id="python-sql-injection"))
    db_session.commit()

    # Cross-user delete blocked (403)
    csrf_u2 = set_session_cookie(client, {"user_id": u2.id, "csrf_token": "other-csrf-token-1234"})
    assert client.post(f"/repos/{repo.id}/delete", data={"csrf_token": csrf_u2}).status_code == 403

    # Missing CSRF blocked (403)
    csrf_u1 = set_session_cookie(client, {"user_id": u1.id, "csrf_token": "owner-csrf-token-1234"})
    assert client.post(f"/repos/{repo.id}/delete").status_code == 403
    assert client.post("/auth/delete-account").status_code == 403

    # Owner deletes project cleanly
    del_repo = client.post(
        f"/repos/{repo.id}/delete",
        data={"csrf_token": csrf_u1},
        follow_redirects=False,
    )
    assert del_repo.status_code == 303
    assert db_session.get(Repository, repo.id) is None

    # Owner deletes account cleanly
    del_acc = client.post(
        "/auth/delete-account",
        data={"csrf_token": csrf_u1},
        follow_redirects=False,
    )
    assert del_acc.status_code == 303
    assert db_session.get(User, u1.id) is None
    assert db_session.query(LessonProgress).filter_by(user_id=u1.id).count() == 0


def test_partial_scan_limit_and_osv_timeout_fallback(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(5):
            zf.writestr(f"repo/file_{i}.py", f"x = {i}\n")
    zip_path = tmp_path / "big.zip"
    zip_path.write_bytes(buf.getvalue())

    skipped = [0]
    extracted = extract_zip_safely(
        zip_path=zip_path,
        dest_dir=tmp_path / "out",
        max_files=2,
        skipped_counter=skipped,
    )
    assert len(extracted) == 2
    assert skipped[0] == 3

    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    warnings: list[str] = []
    deps = [
        PackageDependency(
            ecosystem="PyPI",
            name="requests",
            version="2.25.0",
            file_path="requirements.txt",
            line_number=1,
        )
    ]
    with httpx.Client(transport=httpx.MockTransport(timeout_handler)) as http:
        res = scan_dependencies_with_osv(deps, client=http, warnings_out=warnings)
    assert res == []
    assert any("OSV.dev" in w for w in warnings)


def test_optional_ai_disabled_by_default_and_fernet_roundtrip():
    assert is_ai_enabled() is False
    assert explain_finding_with_ai("SQLi", "bad query", "f'SELECT...'") is None

    encrypted = encrypt_token("ghp_fakeTokenForTestOnly123")
    assert "ghp_fakeTokenForTestOnly123" not in encrypted
    assert decrypt_token(encrypted) == "ghp_fakeTokenForTestOnly123"


def test_projects_route_redirects_to_login_or_dashboard(client, db_session):
    unauth = client.get("/projects", follow_redirects=False)
    assert unauth.status_code == 303
    assert unauth.headers["location"] == "/auth/login"

    user = User(github_id=985, username="proj_redir", encrypted_token=encrypt_token("tok"))
    db_session.add(user)
    db_session.commit()
    set_session_cookie(client, {"user_id": user.id, "csrf_token": "proj-csrf-token-12345"})
    authed = client.get("/projects", follow_redirects=False)
    assert authed.status_code == 303
    assert authed.headers["location"] == "/dashboard"
