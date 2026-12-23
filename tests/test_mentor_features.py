"""Tests for Secure Coding Mentor features: AST scanners, stack detection, Academy, and autofix."""

import httpx

from app.models import Finding, LessonProgress, Repository, Scan, User
from app.scanners.config_hygiene import scan_config_and_hygiene
from app.scanners.frontend import scan_frontend_file
from app.scanners.python_quality import scan_python_quality
from app.scanners.python_security import scan_python_security
from app.scanners.secrets import scan_text_for_secrets
from app.services.autofix import generate_autofix_patches
from app.services.crypto import encrypt_token
from app.services.github import create_autofix_pull_request
from app.services.scoring import calculate_score
from app.services.stack_detector import detect_stack
from tests.conftest import set_session_cookie


def test_stack_detector_identifies_frameworks_dbs_and_infra():
    files = [
        ("requirements.txt", "fastapi==0.115.0\nsqlalchemy==2.0.36\npsycopg2-binary==2.9.9\n"),
        ("Dockerfile", "FROM python:3.12-slim\n"),
        (".github/workflows/ci.yml", "name: CI\n"),
        ("frontend/App.tsx", "export default function App() { return null; }\n"),
    ]
    stack = detect_stack(files)
    assert "Python" in stack
    assert "FastAPI" in stack
    assert "SQLAlchemy" in stack
    assert "PostgreSQL" in stack
    assert "Docker" in stack
    assert "GitHub Actions" in stack
    assert "React" in stack


def test_python_security_scanner_detects_key_rules():
    code = """
import hashlib, os, pickle, random, requests, subprocess, tempfile, yaml, jwt
from flask import Flask, redirect, request
from jinja2 import Environment, Markup

eval(user_expr)
pickle.loads(raw_bytes)
cfg = yaml.load(data, Loader=yaml.Loader)
subprocess.run("echo hello world", shell=True)
cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
env = Environment(autoescape=False)
html = Markup(user_input)
app = Flask(__name__)
app.run(host="0.0.0.0", debug=True)
DEBUG = True
ALLOWED_HOSTS = ["*"]
@csrf_exempt
def update_profile():
    pass
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
r = requests.get("https://example.com", verify=False)
h = hashlib.md5(b"abc").hexdigest()
token = "".join(random.choices("abcd", k=16))
jwt.decode(tok, options={"verify_signature": False})
p = tempfile.mktemp()
def redir():
    return redirect(request.args.get("next"))
def read_f(name):
    return open(os.path.join("/uploads", name)).read()
def check_auth(user):
    assert user.is_admin
try:
    do_work()
except:
    pass
"""
    findings = scan_python_security("app/service.py", code)
    rule_ids = {f.rule_id for f in findings}
    expected = {
        "python-eval-exec",
        "python-unsafe-pickle",
        "python-unsafe-yaml",
        "python-command-injection",
        "python-sql-injection",
        "python-jinja-xss",
        "flask-debug-true",
        "python-bind-all-interfaces",
        "django-debug-true",
        "django-allowed-hosts-wildcard",
        "django-csrf-exempt",
        "cors-wildcard-credentials",
        "python-tls-verify-disabled",
        "python-requests-no-timeout",
        "python-weak-hash",
        "python-insecure-random",
        "python-jwt-insecure",
        "python-tempfile-mktemp",
        "python-open-redirect",
        "python-path-traversal",
        "python-assert-auth",
        "python-broad-except-pass",
    }
    assert expected.issubset(rule_ids)


def test_python_quality_scanner_detects_bug_hints():
    code = """
import json

def add(item, items=[]):
    id = 5
    f = open("a.txt")
    msg = f"static text"
    if item == None:
        return items
        print("never")
    try:
        return f.read()
    except:
        return None
"""
    findings = scan_python_quality("app/utils.py", code)
    rule_ids = {f.rule_id for f in findings}
    assert "py-unused-import" in rule_ids
    assert "py-mutable-default" in rule_ids
    assert "py-shadowed-builtin" in rule_ids
    assert "py-unclosed-file" in rule_ids
    assert "py-fstring-no-placeholders" in rule_ids
    assert "py-eq-none" in rule_ids
    assert "py-unreachable-code" in rule_ids
    assert "py-bare-except" in rule_ids
    assert all(f.category == "bug/quality" for f in findings)


def test_config_hygiene_and_frontend_scanners():
    cfg_findings = scan_config_and_hygiene(
        [
            (".env", "SECRET=nope"),
            (".gitignore", "*.log\n"),
            ("requirements.txt", "fastapi\nrequests>=2.0\n"),
            (
                ".github/workflows/ci.yml",
                "on: pull_request_target\npermissions: write-all\n"
                "steps:\n  - uses: third/act@v1\n"
                "    ref: ${{ github.event.pull_request.head.sha }}\n"
                "  - run: echo ${{ secrets.API_KEY }}\n",
            ),
            ("docker-compose.yml", "services:\n  db:\n    ports:\n      - '5432:5432'\n"),
        ]
    )
    cfg_rules = {f.rule_id for f in cfg_findings}
    assert "config-committed-env-file" in cfg_rules
    assert "config-gitignore-missing-entries" in cfg_rules
    assert "config-unpinned-dependencies" in cfg_rules
    assert "gha-pull-request-target" in cfg_rules
    assert "gha-write-all-permissions" in cfg_rules
    assert "gha-secret-echoed" in cfg_rules
    assert "gha-unpinned-action" in cfg_rules
    assert "compose-db-exposed-all-interfaces" in cfg_rules
    assert "config-missing-readme-or-security" in cfg_rules

    html = (
        '<script src="https://cdn.example.com/app.js"></script>\n'
        '<img src="http://insecure.example.com/a.png">\n'
        '<button onclick="go({{ name }})">Go</button>\n'
    )
    js = (
        "el.innerHTML = userData;\nconst x = eval(raw);\nlocalStorage.setItem('auth_token', tok);\n"
    )
    fe_rules = {f.rule_id for f in scan_frontend_file("index.html", html)}
    fe_rules |= {f.rule_id for f in scan_frontend_file("app.js", js)}
    assert {
        "frontend-missing-sri",
        "frontend-mixed-content",
        "frontend-inline-event-handler",
        "frontend-innerhtml-xss",
        "frontend-js-eval",
        "frontend-localstorage-token",
    }.issubset(fe_rules)


def test_false_positive_downgrade_and_real_aws_key_scores_low():
    # Generic secret inside tests/ should be skipped completely
    test_secret = scan_text_for_secrets("tests/test_app.py", 'DB_PASSWORD = "realLookingValue999"')
    assert test_secret == []

    # Real AWS key in production code forces score <= 59 (not A/B/C)
    aws_findings = scan_text_for_secrets("app/config.py", 'AWS_KEY = "AKIA' + 'IOSFODNN7EXAMPLE"')
    breakdown = calculate_score(aws_findings)
    assert breakdown.score <= 59
    assert breakdown.deductions


def test_autofix_generates_safe_in_memory_diffs():
    file_contents = {
        "Dockerfile": "FROM python:latest\nADD app.py /app/\nCMD ['python', 'app.py']\n",
        ".gitignore": "*.log\n",
        "requirements.txt": "requests==2.25.0\n",
        "app/helper.py": (
            "import hashlib, yaml, requests, subprocess\n"
            "cfg = yaml.load(raw, Loader=yaml.Loader)\n"
            "h = hashlib.md5(b'data').hexdigest()\n"
            "r = requests.get('https://example.com', verify=False)\n"
            "subprocess.run('echo hi', shell=True)\n"
            "def f(x, items=[]):\n"
            "    if x == None:\n"
            "        return items\n"
        ),
    }
    findings = [
        Finding(
            scanner_type="dockerfile",
            rule_id="dockerfile-latest-tag",
            severity="medium",
            file_path="Dockerfile",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="dockerfile",
            rule_id="dockerfile-add-instead-of-copy",
            severity="low",
            file_path="Dockerfile",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="dockerfile",
            rule_id="dockerfile-root-user",
            severity="high",
            file_path="Dockerfile",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="dockerfile",
            rule_id="dockerfile-missing-healthcheck",
            severity="low",
            file_path="Dockerfile",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="config",
            rule_id="config-gitignore-missing-entries",
            severity="medium",
            file_path=".gitignore",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="dependency",
            rule_id="GHSA-test",
            severity="high",
            file_path="requirements.txt",
            autofix_available=True,
            description="",
            fix_suggestion="Upgrade requests to version 2.32.3 or newer.",
        ),
        Finding(
            scanner_type="python_security",
            rule_id="python-unsafe-yaml",
            severity="high",
            file_path="app/helper.py",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="python_security",
            rule_id="python-weak-hash",
            severity="medium",
            file_path="app/helper.py",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="python_security",
            rule_id="python-tls-verify-disabled",
            severity="high",
            file_path="app/helper.py",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="python_security",
            rule_id="python-requests-no-timeout",
            severity="low",
            file_path="app/helper.py",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="python_security",
            rule_id="python-command-injection",
            severity="critical",
            file_path="app/helper.py",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="python_quality",
            rule_id="py-mutable-default",
            severity="medium",
            file_path="app/helper.py",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
        Finding(
            scanner_type="python_quality",
            rule_id="py-eq-none",
            severity="low",
            file_path="app/helper.py",
            autofix_available=True,
            description="",
            fix_suggestion="",
        ),
    ]

    patches = {p.file_path: p for p in generate_autofix_patches(file_contents, findings)}
    assert "COPY app.py /app/" in patches["Dockerfile"].updated_content
    assert "USER appuser" in patches["Dockerfile"].updated_content
    assert "HEALTHCHECK" in patches["Dockerfile"].updated_content
    assert "TODO(PipeGuard)" in patches["Dockerfile"].updated_content
    assert ".env" in patches[".gitignore"].updated_content
    assert "requests==2.32.3" in patches["requirements.txt"].updated_content
    py_fixed = patches["app/helper.py"].updated_content
    assert "yaml.safe_load(raw)" in py_fixed
    assert "hashlib.sha256" in py_fixed
    assert "verify=True" in py_fixed
    assert "timeout=10" in py_fixed
    assert "shell=False" in py_fixed
    assert "items=None" in py_fixed
    assert "is None" in py_fixed


def test_academy_pages_and_progress_tracking(client, db_session):
    assert client.get("/academy").status_code == 200
    assert client.get("/academy/owasp-top-10").status_code == 200
    assert client.get("/academy/checklist").status_code == 200
    assert client.get("/academy/learning-path").status_code == 200
    lesson = client.get("/academy/rules/python-sql-injection")
    assert lesson.status_code == 200
    assert "Quick Self-Check Quiz" in lesson.text
    assert client.get("/academy/rules/does-not-exist").status_code == 404

    user = User(github_id=901, username="learner", encrypted_token=encrypt_token("tok"))
    db_session.add(user)
    db_session.commit()
    csrf = set_session_cookie(client, {"user_id": user.id, "csrf_token": "learn-csrf-12345678"})

    resp = client.post(
        "/academy/rules/python-sql-injection/complete",
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 200
    assert "Lesson Completed" in resp.text
    assert db_session.query(LessonProgress).filter_by(user_id=user.id).count() == 1


def test_create_pr_uses_new_branch_and_never_pushes_default_branch():
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "base_sha"}})
        if request.method == "GET" and request.url.path.endswith("/git/commits/base_sha"):
            return httpx.Response(200, json={"tree": {"sha": "tree_sha"}})
        if request.method == "POST" and request.url.path.endswith("/git/blobs"):
            return httpx.Response(201, json={"sha": "blob_sha"})
        if request.method == "POST" and request.url.path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "new_tree_sha"})
        if request.method == "POST" and request.url.path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "new_commit_sha"})
        if request.method == "POST" and request.url.path.endswith("/git/refs"):
            return httpx.Response(201, json={"ref": "refs/heads/pipeguard/fixes-123"})
        if request.method == "POST" and request.url.path.endswith("/pulls"):
            return httpx.Response(201, json={"html_url": "https://github.com/o/r/pull/1"})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        res = create_autofix_pull_request(
            full_name="o/r",
            base_branch="main",
            new_branch="pipeguard/fixes-123",
            files={".gitignore": ".env\n"},
            commit_message="fix: hygiene",
            pr_title="PipeGuard fix",
            pr_body="Safe fixes",
            access_token="tok",
            client=http,
        )

    assert res["html_url"] == "https://github.com/o/r/pull/1"
    # Confirm we never PATCHed refs/heads/main
    assert not any(m == "PATCH" for m, _ in calls)
    assert ("POST", "/repos/o/r/git/refs") in calls
    assert ("POST", "/repos/o/r/pulls") in calls


def test_create_pr_requires_write_scope_redirect(client, db_session):
    user = User(
        github_id=902,
        username="readonly_user",
        encrypted_token=encrypt_token("tok"),
        has_write_scope=False,
    )
    db_session.add(user)
    db_session.flush()
    repo = Repository(user_id=user.id, full_name="readonly_user/app")
    db_session.add(repo)
    db_session.flush()
    db_session.add(
        Scan(repository_id=repo.id, status="completed", trigger="manual", score=90, grade="A")
    )
    db_session.commit()

    csrf = set_session_cookie(client, {"user_id": user.id, "csrf_token": "ro-csrf-12345678"})
    resp = client.post(
        f"/repos/{repo.id}/create-pr",
        headers={"X-CSRF-Token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/auth/enable-autofix")


def test_batch2_academy_guide_filters_and_glossary(client):
    index = client.get("/academy")
    assert index.status_code == 200
    assert "Guide and legend" in index.text
    assert "Auto-fix available only" in index.text
    assert 'title="CWE (Common Weakness Enumeration)' in index.text

    filtered = client.get("/academy?q=sql&category=security&severity=critical")
    assert filtered.status_code == 200
    assert "python-sql-injection" in filtered.text
    assert "Showing" in filtered.text

    autofix = client.get("/academy?autofix=1")
    assert autofix.status_code == 200
    assert "Auto-fix" in autofix.text
    assert "Showing" in autofix.text

    empty = client.get("/academy?q=no-such-rule-xyz-999")
    assert empty.status_code == 200
    assert "No lessons matched your filters." in empty.text

    glossary = client.get("/academy/glossary")
    assert glossary.status_code == 200
    for term in ("CWE", "OWASP", "CVE", "SAST", "SQL Injection", "XSS", "CSRF", "SSRF"):
        assert term in glossary.text
    assert "/academy/rules/" in glossary.text

    lesson = client.get("/academy/rules/python-sql-injection")
    assert lesson.status_code == 200
    assert "js-quiz-section" in lesson.text
    assert "js-quiz-score" in lesson.text
    assert 'title="CWE (Common Weakness Enumeration)' in lesson.text


def test_batch2_demo_copy_and_dashboard_onboarding(client, db_session):
    demo = client.get("/demo")
    assert demo.status_code == 200
    assert "Python code security issues" in demo.text
    assert "bug &amp; quality hints" in demo.text
    assert "Academy lesson" in demo.text
    assert 'aria-label="Public GitHub repository URL"' in demo.text

    user = User(github_id=903, username="mentor_user", encrypted_token=encrypt_token("tok"))
    db_session.add(user)
    db_session.flush()
    repo = Repository(user_id=user.id, full_name="mentor_user/api", issues_fixed_total=4)
    db_session.add(repo)
    db_session.add(LessonProgress(user_id=user.id, rule_id="python-sql-injection"))
    db_session.commit()

    set_session_cookie(client, {"user_id": user.id, "csrf_token": "dash-csrf-12345678"})
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "Start in 3 steps" in dash.text
    assert "Lessons Read" in dash.text
    assert "Issues Fixed" in dash.text
    assert ">4<" in dash.text
    assert ">1<" in dash.text
