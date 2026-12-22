"""Static AST-based Python security scanner (zero code execution)."""

import ast

from app.rules.catalog import get_rule_meta
from app.scanners.common import is_test_or_docs_path, make_fingerprint, make_snippet
from app.schemas.scan import FindingItem, Severity

_SENSITIVE_NAME_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "key",
    "otp",
    "code",
    "nonce",
    "salt",
    "csrf",
    "session",
    "auth",
    "reset",
)


def _attr_chain(node: ast.AST) -> str:
    """Resolve dotted attribute chains like 'subprocess.run' or 'hashlib.md5'."""
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_const_bool(node: ast.AST | None, target: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is target


def _is_dynamic_sql(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            lower = node.left.value.lower()
            if any(kw in lower for kw in ("select ", "insert ", "update ", "delete ", "where ")):
                return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
    ):
        lower = node.func.value.value.lower()
        if any(kw in lower for kw in ("select ", "insert ", "update ", "delete ", "where ")):
            return True
    return False


def _make_finding(
    rule_id: str,
    file_path: str,
    line_no: int | None,
    content: str,
    description: str,
    fix_suggestion: str,
    preview: str | None = None,
    severity_override: Severity | None = None,
) -> FindingItem:
    meta = get_rule_meta(rule_id)
    in_tests = is_test_or_docs_path(file_path)
    sev: Severity = severity_override or meta.severity  # type: ignore[assignment]
    note: str | None = None
    if in_tests:
        sev = "low"
        note = "Located in tests/docs/examples — downgraded to low severity."
    snippet = make_snippet(content, line_no)
    return FindingItem(
        scanner_type="python_security",
        rule_id=rule_id,
        severity=sev,
        category=meta.category,  # type: ignore[arg-type]
        cwe=meta.cwe,
        owasp=meta.owasp,
        file_path=file_path,
        line_number=line_no,
        masked_preview=preview,
        code_snippet=snippet,
        autofix_available=meta.autofix_available,
        in_test_or_docs=in_tests,
        note=note,
        fingerprint=make_fingerprint(rule_id, file_path, line_no, preview),
        description=description,
        fix_suggestion=fix_suggestion,
    )


def scan_python_security(file_path: str, content: str) -> list[FindingItem]:
    """Run AST-based Python security rules on a single .py file."""
    if not file_path.lower().endswith(".py") or not content.strip():
        return []

    try:
        tree = ast.parse(content, filename=file_path)
    except (SyntaxError, ValueError):
        return []

    in_tests = is_test_or_docs_path(file_path)
    findings: list[FindingItem] = []
    seen: set[tuple[str, int]] = set()

    def add(
        rule_id: str,
        line_no: int,
        desc: str,
        fix: str,
        preview: str | None = None,
        severity_override: Severity | None = None,
    ) -> None:
        key = (rule_id, line_no)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_finding(
                rule_id, file_path, line_no, content, desc, fix, preview, severity_override
            )
        )

    # Track names assigned dynamic SQL strings (e.g., query = f"SELECT ..."; cursor.execute(query))
    dynamic_sql_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_dynamic_sql(node.value):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    dynamic_sql_vars.add(tgt.id)

    for node in ast.walk(tree):
        line_no = getattr(node, "lineno", 1)

        # Assignments: Django DEBUG = True, ALLOWED_HOSTS = ["*"], bind host = "0.0.0.0"
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if not isinstance(tgt, ast.Name):
                    continue
                if tgt.id == "DEBUG" and _is_const_bool(node.value, True) and not in_tests:
                    add(
                        "django-debug-true",
                        line_no,
                        "DEBUG is hardcoded to True.",
                        'Read DEBUG from env: os.getenv("DEBUG", "False").lower() == "true".',
                        "DEBUG = True",
                    )
                elif (
                    tgt.id == "ALLOWED_HOSTS" and isinstance(node.value, ast.List) and not in_tests
                ):
                    if any(isinstance(e, ast.Constant) and e.value == "*" for e in node.value.elts):
                        add(
                            "django-allowed-hosts-wildcard",
                            line_no,
                            "ALLOWED_HOSTS contains wildcard '*'.",
                            "Set ALLOWED_HOSTS explicitly from environment variables.",
                            'ALLOWED_HOSTS = ["*"]',
                        )

        # Decorators: @csrf_exempt
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not in_tests:
            for dec in node.decorator_list:
                dec_name = _attr_chain(dec.func if isinstance(dec, ast.Call) else dec)
                if dec_name.endswith("csrf_exempt"):
                    add(
                        "django-csrf-exempt",
                        dec.lineno,
                        f"View '{node.name}' disables CSRF protection via @csrf_exempt.",
                        "Remove @csrf_exempt unless this is a signature-verified webhook.",
                        "@csrf_exempt",
                    )

        # Assert used for auth/permission checks (skip inside test suites!)
        if isinstance(node, ast.Assert) and not in_tests:
            expr_src = ast.unparse(node.test).lower() if hasattr(ast, "unparse") else ""
            if any(
                k in expr_src
                for k in (
                    "is_admin",
                    "is_auth",
                    "authenticated",
                    "permission",
                    "role",
                    "user.id",
                    "owner",
                )
            ):
                add(
                    "python-assert-auth",
                    line_no,
                    "Python assert statement used for an authorization/security check.",
                    "Replace assert with if/raise PermissionError or HTTPException(403).",
                    "assert ...",
                )

        # Broad except: pass / except Exception: pass
        if isinstance(node, ast.ExceptHandler):
            is_broad = node.type is None or (
                isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
            )
            if (
                is_broad
                and len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
                and not in_tests
            ):
                add(
                    "python-broad-except-pass",
                    line_no,
                    "Broad exception handler silently swallows errors with pass.",
                    "Catch specific exception types and log or handle errors explicitly.",
                    "except: pass",
                )

        # Function calls
        if not isinstance(node, ast.Call):
            continue

        chain = _attr_chain(node.func)
        short = chain.split(".")[-1] if chain else ""

        # eval / exec / compile with dynamic input
        if chain in {"eval", "exec", "compile", "builtins.eval", "builtins.exec"}:
            if node.args and not isinstance(node.args[0], ast.Constant) and not in_tests:
                lower_fp = file_path.lower()
                is_compile_helper = (
                    isinstance(node.args[0], ast.Call)
                    and _attr_chain(node.args[0].func) == "compile"
                )
                sev_ov: Severity | None = None
                if is_compile_helper or lower_fp.endswith(("/cli.py", "/config.py")):
                    sev_ov = "medium"
                add(
                    "python-eval-exec",
                    line_no,
                    f"Dynamic code execution via {chain}() with non-literal input.",
                    "Use ast.literal_eval() for literals or avoid dynamic code execution.",
                    f"{chain}(...)",
                    severity_override=sev_ov,
                )

        # pickle / marshal / shelve
        if chain in {
            "pickle.load",
            "pickle.loads",
            "cPickle.load",
            "cPickle.loads",
            "marshal.load",
            "marshal.loads",
            "shelve.open",
        }:
            if not in_tests:
                add(
                    "python-unsafe-pickle",
                    line_no,
                    f"Unsafe deserialization via {chain}() can execute arbitrary code.",
                    "Replace with json.loads() or validate strictly before loading.",
                    f"{chain}(...)",
                )

        # yaml.load without SafeLoader
        if chain == "yaml.load":
            loader = _kwarg(node, "Loader")
            loader_name = _attr_chain(loader) if loader else ""
            if loader_name not in {
                "SafeLoader",
                "yaml.SafeLoader",
                "CSafeLoader",
                "yaml.CSafeLoader",
            }:
                add(
                    "python-unsafe-yaml",
                    line_no,
                    "yaml.load() called without SafeLoader.",
                    "Replace yaml.load(...) with yaml.safe_load(...).",
                    "yaml.load(...)",
                )

        # subprocess shell=True / os.system / os.popen
        if chain in {"os.system", "os.popen"}:
            add(
                "python-command-injection",
                line_no,
                f"Shell command execution via {chain}() risks command injection.",
                "Use subprocess.run([cmd, arg1, ...], shell=False) with validated args.",
                f"{chain}(...)",
            )
        elif chain.startswith("subprocess.") and short in {
            "run",
            "Popen",
            "call",
            "check_output",
            "check_call",
        }:
            if _is_const_bool(_kwarg(node, "shell"), True):
                add(
                    "python-command-injection",
                    line_no,
                    f"{chain}() called with shell=True.",
                    "Pass command arguments as a list and set shell=False.",
                    "shell=True",
                )

        # SQL injection: execute() / text() with f-string, %, +, .format
        if short in {"execute", "executemany", "text"} and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.Call) and _attr_chain(arg0.func).endswith("text") and arg0.args:
                arg0 = arg0.args[0]
            is_sqli = _is_dynamic_sql(arg0) or (
                isinstance(arg0, ast.Name) and arg0.id in dynamic_sql_vars
            )
            if is_sqli and not in_tests:
                add(
                    "python-sql-injection",
                    line_no,
                    f"SQL query built with string formatting passed to {short}().",
                    "Use parameterized queries / bound parameters or ORM methods.",
                    f"{short}(dynamic SQL)",
                )

        # Jinja2 autoescape=False / Markup(dynamic)
        if short == "Environment":
            ae = _kwarg(node, "autoescape")
            if _is_const_bool(ae, False) and not in_tests:
                add(
                    "python-jinja-xss",
                    line_no,
                    "Jinja2 Environment configured with autoescape=False.",
                    "Enable autoescape=True (or select_autoescape()) to prevent XSS.",
                    "autoescape=False",
                )
        if (
            short == "Markup"
            and node.args
            and not isinstance(node.args[0], ast.Constant)
            and not in_tests
        ):
            add(
                "python-jinja-xss",
                line_no,
                "Markup() called with non-literal value (potential XSS).",
                "Avoid wrapping user-controlled data in Markup(); rely on autoescaping.",
                "Markup(var)",
            )

        # Flask debug=True / uvicorn host="0.0.0.0"
        if short == "run" and not in_tests:
            if _is_const_bool(_kwarg(node, "debug"), True):
                add(
                    "flask-debug-true",
                    line_no,
                    "Flask app.run() called with debug=True.",
                    "Set debug=False in production and run behind a WSGI server.",
                    "debug=True",
                )
            host_arg = _kwarg(node, "host")
            if isinstance(host_arg, ast.Constant) and host_arg.value == "0.0.0.0":
                add(
                    "python-bind-all-interfaces",
                    line_no,
                    "Server binds to 0.0.0.0 directly in code.",
                    "Default to 127.0.0.1 and read HOST from environment variables.",
                    'host="0.0.0.0"',
                )

        # FastAPI/Starlette CORS wildcard + credentials
        if short == "add_middleware" or short == "CORSMiddleware":
            origins = _kwarg(node, "allow_origins")
            creds = _kwarg(node, "allow_credentials")
            has_wildcard = isinstance(origins, ast.List) and any(
                isinstance(e, ast.Constant) and e.value == "*" for e in origins.elts
            )
            if has_wildcard and _is_const_bool(creds, True):
                add(
                    "cors-wildcard-credentials",
                    line_no,
                    "CORS allows wildcard origin '*' together with allow_credentials=True.",
                    "Replace '*' with an explicit allowlist of trusted HTTPS origins.",
                    'allow_origins=["*"], allow_credentials=True',
                )

        # requests / httpx verify=False & requests missing timeout
        if chain.startswith(("requests.", "httpx.")) and short in {
            "get",
            "post",
            "put",
            "patch",
            "delete",
            "head",
            "request",
        }:
            if _is_const_bool(_kwarg(node, "verify"), False):
                add(
                    "python-tls-verify-disabled",
                    line_no,
                    f"{chain}() disables TLS verification with verify=False.",
                    "Remove verify=False or set verify=True.",
                    "verify=False",
                )
            if chain.startswith("requests.") and _kwarg(node, "timeout") is None and not in_tests:
                add(
                    "python-requests-no-timeout",
                    line_no,
                    f"{chain}() called without an explicit timeout.",
                    "Add timeout=10 so external HTTP calls cannot hang indefinitely.",
                    "missing timeout=",
                )

        # Weak hashing: md5 / sha1
        if chain in {"hashlib.md5", "hashlib.sha1"}:
            if not in_tests:
                add(
                    "python-weak-hash",
                    line_no,
                    f"Weak hash algorithm {chain}() used.",
                    "Use hashlib.sha256() for checksums or Argon2/bcrypt for passwords.",
                    f"{chain}(...)",
                )

        # random used in token/secret/password/otp assignment context
        if chain.startswith("random.") and short in {
            "random",
            "randint",
            "randrange",
            "choice",
            "choices",
            "getrandbits",
        }:
            snippet_lower = (make_snippet(content, line_no) or "").lower()
            if any(part in snippet_lower for part in _SENSITIVE_NAME_PARTS) and not in_tests:
                add(
                    "python-insecure-random",
                    line_no,
                    f"{chain}() appears to generate a security-sensitive value.",
                    "Use Python's secrets module (e.g. secrets.token_urlsafe(32)).",
                    f"{chain}(...)",
                )

        # JWT insecure decode
        if chain in {"jwt.decode"}:
            opts = _kwarg(node, "options")
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values, strict=False):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value in {"verify_signature", "verify"}
                        and _is_const_bool(v, False)
                    ):
                        add(
                            "python-jwt-insecure",
                            line_no,
                            "JWT signature verification is disabled.",
                            "Always verify JWT signatures with an explicit algorithms list.",
                            "verify_signature=False",
                        )
            algos = _kwarg(node, "algorithms")
            if isinstance(algos, ast.List) and any(
                isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algos.elts
            ):
                add(
                    "python-jwt-insecure",
                    line_no,
                    "JWT allows unsigned algorithm 'none'.",
                    "Allow only strong signing algorithms such as ['HS256'] or ['RS256'].",
                    "algorithms=['none']",
                )

        # tempfile.mktemp
        if chain == "tempfile.mktemp":
            add(
                "python-tempfile-mktemp",
                line_no,
                "tempfile.mktemp() is vulnerable to TOCTOU race conditions.",
                "Use tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().",
                "tempfile.mktemp()",
            )

        # Open redirect: RedirectResponse(request.query_params...) or redirect(request.args...)
        if short in {"RedirectResponse", "redirect"} and node.args and not in_tests:
            arg_src = ast.unparse(node.args[0]).lower() if hasattr(ast, "unparse") else ""
            if any(
                src in arg_src
                for src in ("query_params", "request.args", "request.get", "request.form")
            ):
                add(
                    "python-open-redirect",
                    line_no,
                    f"{short}() receives unvalidated request input as redirect target.",
                    "Allow only relative paths starting with a single '/' (not '//').",
                    f"{short}(request input)",
                )

        # Path traversal: open/send_file/FileResponse with os.path.join(...) or variable join
        if short in {"open", "send_file", "FileResponse"} and node.args and not in_tests:
            arg0 = node.args[0]
            if isinstance(arg0, ast.Call) and _attr_chain(arg0.func) in {
                "os.path.join",
                "posixpath.join",
            }:
                if any(not isinstance(a, ast.Constant) for a in arg0.args[1:]):
                    add(
                        "python-path-traversal",
                        line_no,
                        f"{short}() uses os.path.join() with variable input.",
                        "Resolve with Path.resolve() and assert target.is_relative_to(base_dir).",
                        f"{short}(os.path.join(...))",
                    )

    return findings
