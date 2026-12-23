"""Safe in-memory autofix engine generating unified diffs (zero repo execution, zero raw secrets)."""

import ast
import difflib
import re
import shlex
from dataclasses import dataclass

from app.models.finding import Finding
from app.scanners.dockerfile import is_dockerfile

_REQ_UPGRADE_RE = re.compile(r"Upgrade\s+([A-Za-z0-9._-]+)\s+to\s+version\s+([A-Za-z0-9.+_-]+)")
_SUBPROCESS_SHELL_RE = re.compile(
    r"""(subprocess\.(?:run|Popen|call|check_output|check_call)\s*\(\s*)(["'])([^"']+)\2(\s*,\s*[^)]*?)\bshell\s*=\s*True""",
)
_REQ_NO_TIMEOUT_RE = re.compile(
    r"""(requests\.(?:get|post|put|patch|delete|head)\s*\([^)\n]+?)(\s*\))"""
)
_MUTABLE_DEF_RE = re.compile(
    r"""^(\s*def\s+\w+\s*\([^)]*?)\b(\w+)\s*=\s*(\[\]|\{\}|set\(\))([^)]*\)\s*(?:->[^:]+)?\s*:)""",
    re.MULTILINE,
)


@dataclass
class AutofixPatch:
    """Single safe proposed file modification with unified diff preview."""

    file_path: str
    rule_ids: list[str]
    summary: str
    original_content: str
    updated_content: str
    diff_text: str


def _make_diff(file_path: str, old: str, new: str) -> str:
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            n=2,
        )
    )


def _fix_gitignore(content: str) -> tuple[str, list[str]]:
    needed = [
        (".env", ".env"),
        ("venv", "venv/"),
        ("__pycache__", "__pycache__/"),
        ("*.pyc", "*.pyc"),
    ]
    lower = content.lower()
    to_add = [
        entry
        for token, entry in needed
        if token not in lower and not (token == "*.pyc" and "*.py[cod]" in lower)
    ]
    if not to_add:
        return content, []
    sep = "" if (not content or content.endswith("\n")) else "\n"
    updated = content + sep + "\n# Added by PipeGuard\n" + "\n".join(to_add) + "\n"
    return updated, ["config-gitignore-missing-entries"]


def _fix_dockerfile(content: str) -> tuple[str, list[str]]:
    applied: list[str] = []
    lines = content.splitlines()
    new_lines: list[str] = []
    has_non_root_user = False
    has_healthcheck = False

    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        if upper.startswith("ADD ") and "http://" not in stripped and "https://" not in stripped:
            idx = line.upper().find("ADD ")
            line = line[:idx] + "COPY " + line[idx + 4 :]
            if "dockerfile-add-instead-of-copy" not in applied:
                applied.append("dockerfile-add-instead-of-copy")
        if upper.startswith("FROM ") and (
            ":latest" in stripped.lower()
            or ":" not in stripped.split()[1].split("@")[0].rsplit("/", 1)[-1]
        ):
            if "scratch" not in stripped.lower():
                todo = (
                    "# TODO(PipeGuard): pin base image to a specific version tag or SHA256 digest"
                )
                if not new_lines or new_lines[-1].strip() != todo:
                    new_lines.append(todo)
                    if "dockerfile-latest-tag" not in applied:
                        applied.append("dockerfile-latest-tag")
        if upper.startswith("USER "):
            user_val = stripped.split()[1].lower()
            if user_val not in {"root", "0"}:
                has_non_root_user = True
        if upper.startswith("HEALTHCHECK "):
            has_healthcheck = True
        new_lines.append(line)

    if not has_non_root_user:
        insert_idx = next(
            (
                i
                for i, line_item in enumerate(new_lines)
                if line_item.strip().upper().startswith(("CMD ", "ENTRYPOINT "))
            ),
            len(new_lines),
        )
        new_lines.insert(insert_idx, "USER appuser")
        new_lines.insert(insert_idx, "RUN useradd --system --create-home appuser")
        applied.append("dockerfile-root-user")

    if not has_healthcheck:
        insert_idx = next(
            (
                i
                for i, line_item in enumerate(new_lines)
                if line_item.strip().upper().startswith(("CMD ", "ENTRYPOINT "))
            ),
            len(new_lines),
        )
        new_lines.insert(
            insert_idx,
            "HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')\"",
        )
        applied.append("dockerfile-missing-healthcheck")

    updated = "\n".join(new_lines) + ("\n" if content.endswith("\n") or new_lines else "")
    return updated, applied


def _fix_requirements_txt(content: str, file_findings: list[Finding]) -> tuple[str, list[str]]:
    upgrades: dict[str, tuple[str, str]] = {}
    for f in file_findings:
        if f.scanner_type == "dependency":
            m = _REQ_UPGRADE_RE.search(f.fix_suggestion or "")
            if m:
                pkg_name, fixed_ver = m.group(1), m.group(2)
                upgrades[pkg_name.lower()] = (fixed_ver, f.rule_id)

    if not upgrades:
        return content, []

    applied: list[str] = []
    new_lines: list[str] = []
    for raw in content.splitlines():
        m = re.match(r"^(\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*)([A-Za-z0-9.+_-]+)(.*)$", raw)
        if m and m.group(2).lower() in upgrades:
            fixed_ver, rule_id = upgrades[m.group(2).lower()]
            if m.group(3) != fixed_ver:
                raw = f"{m.group(1)}{fixed_ver}{m.group(4)}"
                if rule_id not in applied:
                    applied.append(rule_id)
        new_lines.append(raw)

    updated = "\n".join(new_lines) + ("\n" if content.endswith("\n") else "")
    return updated, applied


def _fix_python_file(content: str, rule_ids: set[str]) -> tuple[str, list[str]]:
    applied: list[str] = []
    updated = content

    if "python-unsafe-yaml" in rule_ids:
        new_val = re.sub(
            r"\byaml\.load\s*\(([^,\n)]+)(?:,\s*Loader\s*=\s*[^)]+)?\)",
            r"yaml.safe_load(\1)",
            updated,
        )
        if new_val != updated:
            updated = new_val
            applied.append("python-unsafe-yaml")

    if "python-tls-verify-disabled" in rule_ids:
        new_val = re.sub(r"\bverify\s*=\s*False\b", "verify=True", updated)
        if new_val != updated:
            updated = new_val
            applied.append("python-tls-verify-disabled")

    if "flask-debug-true" in rule_ids:
        new_val = re.sub(r"\bdebug\s*=\s*True\b", "debug=False", updated)
        if new_val != updated:
            updated = new_val
            applied.append("flask-debug-true")

    if "django-debug-true" in rule_ids:
        new_val = re.sub(
            r"^(\s*DEBUG\s*=\s*)True\b",
            r'\1os.getenv("DEBUG", "False").lower() == "true"',
            updated,
            flags=re.MULTILINE,
        )
        if new_val != updated:
            if not re.search(r"^\s*import\s+os\b", new_val, flags=re.MULTILINE):
                new_val = "import os\n" + new_val
            updated = new_val
            applied.append("django-debug-true")

    if "py-eq-none" in rule_ids:
        new_val = re.sub(r"(?<!=)==\s*None\b", "is None", updated)
        new_val = re.sub(r"!=\s*None\b", "is not None", new_val)
        if new_val != updated:
            updated = new_val
            applied.append("py-eq-none")

    if "python-weak-hash" in rule_ids:
        lines = updated.splitlines()
        changed = False
        for i, line in enumerate(lines):
            if "password" in line.lower() or "passwd" in line.lower():
                continue  # Don't silently swap password hashing — needs Argon2/bcrypt
            new_line = re.sub(r"\bhashlib\.(?:md5|sha1)\b", "hashlib.sha256", line)
            if new_line != line:
                lines[i] = new_line
                changed = True
        if changed:
            updated = "\n".join(lines) + ("\n" if updated.endswith("\n") else "")
            applied.append("python-weak-hash")

    if "python-insecure-random" in rule_ids:
        new_val = re.sub(
            r"\brandom\.(?:choice|choices|randint|randrange|getrandbits)\s*\([^)]*\)",
            "secrets.token_urlsafe(32)",
            updated,
        )
        if new_val != updated:
            if not re.search(r"^\s*import\s+secrets\b", new_val, flags=re.MULTILINE):
                new_val = "import secrets\n" + new_val
            updated = new_val
            applied.append("python-insecure-random")

    if "python-command-injection" in rule_ids:

        def _repl_subproc(match: re.Match[str]) -> str:
            prefix, _quote, cmd_str, middle = match.groups()
            try:
                parts = shlex.split(cmd_str)
            except ValueError:
                return match.group(0)
            if not parts:
                return match.group(0)
            return f"{prefix}{parts!r}{middle}shell=False"

        new_val = _SUBPROCESS_SHELL_RE.sub(_repl_subproc, updated)
        if new_val != updated:
            updated = new_val
            applied.append("python-command-injection")

    if "python-requests-no-timeout" in rule_ids:

        def _repl_timeout(match: re.Match[str]) -> str:
            body, closing = match.groups()
            if "timeout=" in body:
                return match.group(0)
            return f"{body}, timeout=10{closing}"

        new_val = _REQ_NO_TIMEOUT_RE.sub(_repl_timeout, updated)
        if new_val != updated:
            updated = new_val
            applied.append("python-requests-no-timeout")

    if "cors-wildcard-credentials" in rule_ids:
        lines = updated.splitlines()
        changed = False
        for i, line in enumerate(lines):
            if (
                "allow_origins" in line
                and '"*"' in line
                or "'*'" in line
                and "allow_origins" in line
            ):
                note = "# TODO(PipeGuard): replace '*' with an explicit env-driven allowlist (e.g. os.getenv('CORS_ORIGINS', '').split(','))"
                if i == 0 or note not in lines[i - 1]:
                    indent = line[: len(line) - len(line.lstrip())]
                    lines.insert(i, f"{indent}{note}")
                    changed = True
                    break
        if changed:
            updated = "\n".join(lines) + ("\n" if updated.endswith("\n") else "")
            applied.append("cors-wildcard-credentials")

    if "py-mutable-default" in rule_ids:
        m = _MUTABLE_DEF_RE.search(updated)
        if m:
            before, arg_name, default_lit, after = m.groups()
            factory = "[]" if default_lit == "[]" else ("{}" if default_lit == "{}" else "set()")
            sig_line = f"{before}{arg_name}=None{after}"
            insert_pos = m.end()
            # Determine body indent safely
            indent_m = re.match(r"\n([ \t]+)", updated[insert_pos:])
            body_indent = indent_m.group(1) if indent_m else "    "
            guard = (
                f"\n{body_indent}if {arg_name} is None:\n{body_indent}    {arg_name} = {factory}"
            )
            updated = updated[: m.start()] + sig_line + guard + updated[insert_pos:]
            applied.append("py-mutable-default")

    return updated, applied


def generate_autofix_patches(
    file_contents: dict[str, str],
    findings: list[Finding],
) -> list[AutofixPatch]:
    """Generate safe, in-memory unified diff patches grouped by file path."""
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        if f.autofix_available and not f.in_test_or_docs:
            by_file.setdefault(f.file_path, []).append(f)

    patches: list[AutofixPatch] = []
    for file_path, file_findings in sorted(by_file.items()):
        original = file_contents.get(file_path)
        if original is None:
            continue

        rule_ids = {f.rule_id for f in file_findings}
        updated = original
        applied: list[str] = []

        lower = file_path.lower()
        if lower.endswith(".gitignore"):
            updated, applied = _fix_gitignore(original)
        elif is_dockerfile(file_path):
            updated, applied = _fix_dockerfile(original)
        elif lower.endswith("requirements.txt"):
            updated, applied = _fix_requirements_txt(original, file_findings)
        elif lower.endswith(".py"):
            updated, applied = _fix_python_file(original, rule_ids)
            if applied and updated != original:
                try:
                    ast.parse(updated)
                except SyntaxError:
                    # Never propose syntactically invalid Python patches.
                    continue

        if applied and updated != original:
            diff_text = _make_diff(file_path, original, updated)
            patches.append(
                AutofixPatch(
                    file_path=file_path,
                    rule_ids=applied,
                    summary=f"Apply {len(applied)} safe fix(es): {', '.join(applied)}",
                    original_content=original,
                    updated_content=updated,
                    diff_text=diff_text,
                )
            )
    return patches
