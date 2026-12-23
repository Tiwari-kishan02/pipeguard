"""Batch 3 tests: per-rule autofix + AST check, PR errors + .diff, finding status, badge."""

import ast

import httpx
import pytest

from app.models import Finding, Repository, Scan, User
from app.services.autofix import generate_autofix_patches
from app.services.crypto import encrypt_token
from app.services.github import GitHubPRError, create_autofix_pull_request
from tests.conftest import set_session_cookie


def _finding(
    scanner_type: str,
    rule_id: str,
    file_path: str,
    *,
    severity: str = "medium",
    autofix_available: bool = True,
    fix_suggestion: str = "",
) -> Finding:
    return Finding(
        scanner_type=scanner_type,
        rule_id=rule_id,
        severity=severity,
        category="security",
        file_path=file_path,
        autofix_available=autofix_available,
        description="desc",
        fix_suggestion=fix_suggestion,
    )


@pytest.mark.parametrize(
    ("file_path", "rule_id", "scanner_type", "source", "expected_snippet", "fix_suggestion"),
    [
        (
            "Dockerfile",
            "dockerfile-root-user",
            "dockerfile",
            "FROM python:3.12-slim\nCMD ['python', 'app.py']\n",
            "USER appuser",
            "",
        ),
        (
            "Dockerfile",
            "dockerfile-missing-healthcheck",
            "dockerfile",
            "FROM python:3.12-slim\nUSER appuser\nCMD ['python', 'app.py']\n",
            "HEALTHCHECK",
            "",
        ),
        (
            "Dockerfile",
            "dockerfile-add-instead-of-copy",
            "dockerfile",
            "FROM python:3.12-slim\nADD app.py /app/\n",
            "COPY app.py /app/",
            "",
        ),
        (
            "Dockerfile",
            "dockerfile-latest-tag",
            "dockerfile",
            "FROM python:latest\nCMD ['python']\n",
            "TODO(PipeGuard)",
            "",
        ),
        (
            ".gitignore",
            "config-gitignore-missing-entries",
            "config",
            "*.log\n",
            ".env",
            "",
        ),
        (
            "requirements.txt",
            "GHSA-test-1",
            "dependency",
            "requests==2.25.0\n",
            "requests==2.32.3",
            "Upgrade requests to version 2.32.3 or newer.",
        ),
        (
            "app/cfg.py",
            "python-unsafe-yaml",
            "python_security",
            "import yaml\ncfg = yaml.load(raw, Loader=yaml.Loader)\n",
            "yaml.safe_load(raw)",
            "",
        ),
        (
            "app/web.py",
            "flask-debug-true",
            "python_security",
            "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n",
            "debug=False",
            "",
        ),
        (
            "app/settings.py",
            "django-debug-true",
            "python_security",
            "DEBUG = True\n",
            'os.getenv("DEBUG", "False")',
            "",
        ),
        (
            "app/http.py",
            "python-tls-verify-disabled",
            "python_security",
            "import requests\nr = requests.get('https://example.com', verify=False)\n",
            "verify=True",
            "",
        ),
        (
            "app/hash.py",
            "python-weak-hash",
            "python_security",
            "import hashlib\ndigest = hashlib.md5(b'file').hexdigest()\n",
            "hashlib.sha256",
            "",
        ),
        (
            "app/tok.py",
            "python-insecure-random",
            "python_security",
            "import random\ntok = random.randint(1, 9999)\n",
            "secrets.token_urlsafe(32)",
            "",
        ),
        (
            "app/cmp.py",
            "py-eq-none",
            "python_quality",
            "def f(x):\n    return x == None\n",
            "x is None",
            "",
        ),
        (
            "app/mut.py",
            "py-mutable-default",
            "python_quality",
            "def add(x, items=[]):\n    items.append(x)\n    return items\n",
            "if items is None:",
            "",
        ),
        (
            "app/cmd.py",
            "python-command-injection",
            "python_security",
            "import subprocess\nsubprocess.run('echo hi', shell=True)\n",
            "shell=False",
            "",
        ),
        (
            "app/req.py",
            "python-requests-no-timeout",
            "python_security",
            "import requests\nrequests.get('https://example.com')\n",
            "timeout=10",
            "",
        ),
        (
            "app/cors.py",
            "cors-wildcard-credentials",
            "python_security",
            "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n",
            "TODO(PipeGuard)",
            "",
        ),
    ],
)
def test_each_autofix_rule_and_python_ast_validity(
    file_path, rule_id, scanner_type, source, expected_snippet, fix_suggestion
):
    patches = generate_autofix_patches(
        {file_path: source},
        [_finding(scanner_type, rule_id, file_path, fix_suggestion=fix_suggestion)],
    )
    assert len(patches) == 1
    patch = patches[0]
    assert expected_snippet in patch.updated_content
    assert patch.diff_text.startswith(f"--- a/{file_path}")
    if file_path.endswith(".py"):
        ast.parse(patch.updated_content)


def test_weak_hash_autofix_skips_password_lines():
    src = "import hashlib\npassword_hash = hashlib.md5(pw.encode()).hexdigest()\n"
    patches = generate_autofix_patches(
        {"app/auth.py": src},
        [_finding("python_security", "python-weak-hash", "app/auth.py")],
    )
    assert patches == []


def test_invalid_python_autofix_is_skipped_by_ast_check():
    broken = "import yaml\ncfg = yaml.load(raw, Loader=yaml.Loader\n"
    patches = generate_autofix_patches(
        {"app/broken.py": broken},
        [_finding("python_security", "python-unsafe-yaml", "app/broken.py")],
    )
    assert patches == []


@pytest.mark.parametrize(
    ("status_code", "headers", "body", "expected_code"),
    [
        (401, {}, {"message": "Bad credentials"}, "expired_token"),
        (403, {"x-ratelimit-remaining": "0"}, {"message": "API rate limit"}, "rate_limited"),
        (429, {}, {"message": "Too many requests"}, "rate_limited"),
        (403, {}, {"message": "Resource not accessible by integration"}, "no_write_access"),
        (404, {}, {"message": "Not Found"}, "no_write_access"),
        (409, {}, {"message": "Conflict"}, "conflict"),
        (422, {}, {"message": "Reference already exists"}, "branch_exists"),
    ],
)
def test_create_pr_maps_github_errors_friendly(status_code, headers, body, expected_code):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/git/ref/heads/main"):
            if status_code in {401, 403, 404, 429}:
                return httpx.Response(status_code, headers=headers, json=body)
            return httpx.Response(200, json={"object": {"sha": "base_sha"}})
        if request.url.path.endswith("/git/commits/base_sha"):
            return httpx.Response(200, json={"tree": {"sha": "tree_sha"}})
        if request.url.path.endswith("/git/blobs"):
            return httpx.Response(201, json={"sha": "blob_sha"})
        if request.url.path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "new_tree_sha"})
        if request.url.path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "new_commit_sha"})
        if request.url.path.endswith("/git/refs"):
            return httpx.Response(status_code, headers=headers, json=body)
        return httpx.Response(500)

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        with pytest.raises(GitHubPRError) as exc_info:
            create_autofix_pull_request(
                full_name="o/r",
                base_branch="main",
                new_branch="pipeguard/fixes-1",
                files={".gitignore": ".env\n"},
                commit_message="fix",
                pr_title="fix",
                pr_body="body",
                access_token="tok",
                client=http,
            )
    assert exc_info.value.code == expected_code


def test_finding_status_badge_and_diff_download(client, db_session, monkeypatch):
    owner = User(
        github_id=950,
        username="owner_b3",
        encrypted_token=encrypt_token("tok-owner"),
        has_write_scope=True,
    )
    other = User(github_id=951, username="other_b3", encrypted_token=encrypt_token("tok-other"))
    db_session.add_all([owner, other])
    db_session.flush()

    repo = Repository(user_id=owner.id, full_name="owner_b3/app", badge_enabled=False)
    db_session.add(repo)
    db_session.flush()

    scan = Scan(repository_id=repo.id, status="completed", trigger="manual", score=86, grade="B")
    db_session.add(scan)
    db_session.flush()

    secret_f = Finding(
        scan_id=scan.id,
        scanner_type="secrets",
        rule_id="aws-access-key-id",
        severity="critical",
        category="security",
        file_path="app/config.py",
        masked_preview="AKIA****MPLE",
        description="Exposed key",
        fix_suggestion="Rotate key.",
    )
    sqli_f = Finding(
        scan_id=scan.id,
        scanner_type="python_security",
        rule_id="python-sql-injection",
        severity="critical",
        category="security",
        file_path="app/db.py",
        autofix_available=False,
        description="SQLi",
        fix_suggestion="Use parameters.",
    )
    git_f = Finding(
        scan_id=scan.id,
        scanner_type="config",
        rule_id="config-gitignore-missing-entries",
        severity="medium",
        category="config",
        file_path=".gitignore",
        autofix_available=True,
        description="Missing .env",
        fix_suggestion="Add .env",
    )
    db_session.add_all([secret_f, sqli_f, git_f])
    db_session.commit()

    # Badge is private by default
    assert client.get(f"/badge/{repo.id}.svg").status_code == 404

    # Owner toggles badge on -> SVG returned
    csrf_owner = set_session_cookie(
        client, {"user_id": owner.id, "csrf_token": "b3-owner-csrf-token-1234"}
    )
    toggle = client.post(
        f"/repos/{repo.id}/badge-toggle",
        data={"csrf_token": csrf_owner},
        follow_redirects=False,
    )
    assert toggle.status_code == 303
    badge_resp = client.get(f"/badge/{repo.id}.svg")
    assert badge_resp.status_code == 200
    assert badge_resp.headers["content-type"].startswith("image/svg+xml")
    assert "B · 86" in badge_resp.text

    # Owner sees committed-secret guidance and human-review example on repo page
    repo_page = client.get(f"/repos/{repo.id}")
    assert repo_page.status_code == 200
    assert "Deleting the file is NOT enough" in repo_page.text
    assert "git filter-repo" in repo_page.text
    assert "Suggested fix example (requires human review" in repo_page.text
    assert "Mark fixed" in repo_page.text
    assert f"/badge/{repo.id}.svg" in repo_page.text

    # Per-finding status toggle updates issues_fixed_total
    r1 = client.post(
        f"/scans/findings/{sqli_f.id}/status",
        data={"status": "fixed"},
        headers={"X-CSRF-Token": csrf_owner},
    )
    assert r1.status_code == 200
    assert "Fixed ✓" in r1.text
    db_session.refresh(repo)
    assert repo.issues_fixed_total == 1

    r2 = client.post(
        f"/scans/findings/{sqli_f.id}/status",
        data={"status": "ignored"},
        headers={"X-CSRF-Token": csrf_owner},
    )
    assert r2.status_code == 200
    assert "Ignored" in r2.text
    db_session.refresh(repo)
    assert repo.issues_fixed_total == 0

    bad = client.post(
        f"/scans/findings/{sqli_f.id}/status",
        data={"status": "bogus"},
        headers={"X-CSRF-Token": csrf_owner},
    )
    assert bad.status_code == 400

    # Mock patch loading for .diff download and no_write_access PR error
    from app.services.autofix import AutofixPatch

    fake_patch = AutofixPatch(
        file_path=".gitignore",
        rule_ids=["config-gitignore-missing-entries"],
        summary="Add .env",
        original_content="*.log\n",
        updated_content="*.log\n.env\n",
        diff_text="--- a/.gitignore\n+++ b/.gitignore\n@@ -1 +1,2 @@\n *.log\n+.env\n",
    )
    monkeypatch.setattr(
        "app.routers.autofix._load_patches_for_repo", lambda *_a, **_kw: [fake_patch]
    )

    diff_resp = client.post(
        f"/repos/{repo.id}/autofix.diff",
        data={"csrf_token": csrf_owner, "selected_files": [".gitignore"]},
    )
    assert diff_resp.status_code == 200
    assert "text/x-diff" in diff_resp.headers["content-type"]
    assert "+.env" in diff_resp.text

    def raise_no_write(*_a, **_kw):
        raise GitHubPRError("no_write_access", "No write access.", status_code=403)

    monkeypatch.setattr("app.routers.autofix.create_autofix_pull_request", raise_no_write)
    pr_err = client.post(
        f"/repos/{repo.id}/create-pr",
        data={"csrf_token": csrf_owner, "selected_files": [".gitignore"]},
    )
    assert pr_err.status_code == 403
    assert "No write access." in pr_err.text
    assert "Download .diff patch" in pr_err.text

    # Other user cannot toggle badge or change finding status
    csrf_other = set_session_cookie(
        client, {"user_id": other.id, "csrf_token": "b3-other-csrf-token-5678"}
    )
    assert (
        client.post(f"/repos/{repo.id}/badge-toggle", data={"csrf_token": csrf_other}).status_code
        == 403
    )
    assert (
        client.post(
            f"/scans/findings/{sqli_f.id}/status",
            data={"status": "ignored"},
            headers={"X-CSRF-Token": csrf_other},
        ).status_code
        == 403
    )
