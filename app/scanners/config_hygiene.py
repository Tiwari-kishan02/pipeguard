"""Configuration, CI/CD (GitHub Actions), docker-compose, and project hygiene scanner."""

import re
from pathlib import PurePosixPath

from app.rules.catalog import get_rule_meta
from app.scanners.common import is_test_or_docs_path, make_fingerprint, make_snippet
from app.schemas.scan import FindingItem, Severity

_REQUIRED_GITIGNORE_TOKENS = (".env", "venv", "__pycache__", "*.pyc")
_ENV_SAFE_NAMES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})
_SHA_REF_RE = re.compile(r"@[0-9a-f]{40}\b", re.IGNORECASE)
_USES_ACTION_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(\S+)")
_ECHO_SECRET_RE = re.compile(r"\becho\b.*\$\{\{\s*secrets\.", re.IGNORECASE)
_DB_PORTS = frozenset({"5432", "3306", "6379", "27017", "1433", "9200"})
_COMPOSE_PORT_RE = re.compile(r"""^\s*-\s*["']?([^"'\s#]+)["']?""")


def _make_config_finding(
    rule_id: str,
    file_path: str,
    line_no: int | None,
    content: str,
    description: str,
    fix_suggestion: str,
    preview: str | None = None,
    in_test_or_docs: bool = False,
) -> FindingItem:
    meta = get_rule_meta(rule_id)
    sev: Severity = "low" if in_test_or_docs else meta.severity  # type: ignore[assignment]
    note = (
        "Located in tests/docs/examples — downgraded to low severity." if in_test_or_docs else None
    )
    return FindingItem(
        scanner_type="config",
        rule_id=rule_id,
        severity=sev,
        category="config",
        cwe=meta.cwe,
        owasp=meta.owasp,
        file_path=file_path,
        line_number=line_no,
        masked_preview=preview,
        code_snippet=make_snippet(content, line_no) if content else None,
        autofix_available=meta.autofix_available and not in_test_or_docs,
        in_test_or_docs=in_test_or_docs,
        note=note,
        fingerprint=make_fingerprint(rule_id, file_path, line_no, preview),
        description=description,
        fix_suggestion=fix_suggestion,
    )


def scan_config_and_hygiene(files: list[tuple[str, str]]) -> list[FindingItem]:
    """Scan repository config files, workflows, compose files, and hygiene rules."""
    findings: list[FindingItem] = []
    lower_names = {PurePosixPath(path).name.lower() for path, _ in files}

    if "readme.md" not in lower_names:
        findings.append(
            _make_config_finding(
                "config-missing-readme-or-security",
                "README.md",
                None,
                "",
                "Repository is missing a README.md file.",
                "Add a README.md describing setup, architecture, and environment variables.",
                "missing README.md",
            )
        )
    if "security.md" not in lower_names:
        findings.append(
            _make_config_finding(
                "config-missing-readme-or-security",
                "SECURITY.md",
                None,
                "",
                "Repository is missing a SECURITY.md vulnerability reporting policy.",
                "Add SECURITY.md with a private contact channel for responsible disclosure.",
                "missing SECURITY.md",
            )
        )

    for rel_path, content in files:
        norm = rel_path.replace("\\", "/")
        lower_path = norm.lower()
        name = PurePosixPath(lower_path).name
        in_tests = is_test_or_docs_path(norm)

        # 1. Committed .env files (excluding safe example templates)
        if (name == ".env" or name.startswith(".env.")) and name not in _ENV_SAFE_NAMES:
            findings.append(
                _make_config_finding(
                    "config-committed-env-file",
                    norm,
                    1,
                    "",
                    f"Sensitive environment file '{norm}' appears to be committed.",
                    "Rotate secrets inside, run 'git rm --cached', and add .env to .gitignore.",
                    name,
                    in_test_or_docs=in_tests,
                )
            )

        # 2. Root .gitignore missing essential entries
        if norm == ".gitignore":
            lines_lower = content.lower()
            missing = [
                tok
                for tok in _REQUIRED_GITIGNORE_TOKENS
                if tok not in lines_lower and not (tok == "*.pyc" and "*.py[cod]" in lines_lower)
            ]
            if missing:
                missing_str = ", ".join(missing)
                findings.append(
                    _make_config_finding(
                        "config-gitignore-missing-entries",
                        norm,
                        1,
                        "",
                        f".gitignore is missing recommended entries: {missing_str}.",
                        f"Add {missing_str} to .gitignore to avoid committing secrets.",
                        missing_str,
                    )
                )

        # 3. Unpinned requirements.txt / wildcard package.json versions
        if name == "requirements.txt" and not in_tests:
            unpinned_lines: list[tuple[int, str]] = []
            for idx, raw in enumerate(content.splitlines(), start=1):
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith(("-", "--", "git+", "http://", "https://")):
                    continue
                if "==" not in line:
                    pkg = re.split(r"[<>=!~;\[]", line, maxsplit=1)[0].strip()
                    if pkg:
                        unpinned_lines.append((idx, pkg))
            if unpinned_lines:
                first_line, first_pkg = unpinned_lines[0]
                count = len(unpinned_lines)
                findings.append(
                    _make_config_finding(
                        "config-unpinned-dependencies",
                        norm,
                        first_line,
                        content,
                        f"{count} package(s) in {norm} are unpinned (e.g., {first_pkg}).",
                        "Pin exact versions (pkg==x.y.z) or commit a lockfile.",
                        f"{count} unpinned",
                    )
                )

        if name == "package.json" and '"*"' in content and not in_tests:
            for idx, raw in enumerate(content.splitlines(), start=1):
                if re.search(r':\s*"\*"', raw):
                    findings.append(
                        _make_config_finding(
                            "config-unpinned-dependencies",
                            norm,
                            idx,
                            content,
                            "package.json contains a wildcard '*' dependency version.",
                            "Replace '*' with an exact semver version or lockfile entry.",
                            'version "*"',
                        )
                    )
                    break

        # 4. GitHub Actions workflow checks
        if lower_path.startswith(".github/workflows/") and lower_path.endswith((".yml", ".yaml")):
            has_pr_target = "pull_request_target" in content
            has_head_checkout = "pull_request.head" in content
            if has_pr_target and has_head_checkout:
                line_no = next(
                    (
                        idx
                        for idx, line in enumerate(content.splitlines(), 1)
                        if "pull_request_target" in line
                    ),
                    1,
                )
                findings.append(
                    _make_config_finding(
                        "gha-pull-request-target",
                        norm,
                        line_no,
                        content,
                        "Workflow uses pull_request_target and checks out untrusted PR head code.",
                        "Switch to pull_request or never execute PR code with repo secrets.",
                        "pull_request_target",
                    )
                )

            for idx, raw in enumerate(content.splitlines(), start=1):
                if re.search(r"^\s*permissions:\s*write-all\b", raw):
                    findings.append(
                        _make_config_finding(
                            "gha-write-all-permissions",
                            norm,
                            idx,
                            content,
                            "Workflow grants overly broad 'permissions: write-all'.",
                            "Replace with 'permissions: contents: read' and minimal scopes.",
                            "write-all",
                        )
                    )
                if _ECHO_SECRET_RE.search(raw):
                    findings.append(
                        _make_config_finding(
                            "gha-secret-echoed",
                            norm,
                            idx,
                            content,
                            "Workflow echoes a GitHub Actions secret expression.",
                            "Remove echo/print of secrets; pass them via env: only where needed.",
                            "echo secrets.*",
                        )
                    )
                uses_m = _USES_ACTION_RE.match(raw)
                if (
                    uses_m
                    and not uses_m.group(1).startswith("actions/")
                    and not _SHA_REF_RE.search(raw)
                ):
                    findings.append(
                        _make_config_finding(
                            "gha-unpinned-action",
                            norm,
                            idx,
                            content,
                            f"Action '{uses_m.group(1)}' is not pinned to a commit SHA.",
                            "Pin third-party actions to a verified 40-character commit SHA.",
                            uses_m.group(1),
                        )
                    )

        # 5. docker-compose exposing DB ports on 0.0.0.0 or unqualified host interface
        if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
            for idx, raw in enumerate(content.splitlines(), start=1):
                pm = _COMPOSE_PORT_RE.match(raw)
                if not pm:
                    continue
                mapping = pm.group(1)
                parts = mapping.split(":")
                if len(parts) == 2:
                    host_port, container_port = parts[0], parts[1].split("/", 1)[0]
                    if container_port in _DB_PORTS and host_port.isdigit():
                        findings.append(
                            _make_config_finding(
                                "compose-db-exposed-all-interfaces",
                                norm,
                                idx,
                                content,
                                f"DB port {container_port} exposed on all interfaces ({mapping}).",
                                f'Bind to "127.0.0.1:{host_port}:{container_port}".',
                                mapping,
                            )
                        )
                elif len(parts) == 3 and parts[0] == "0.0.0.0":
                    container_port = parts[2].split("/", 1)[0]
                    if container_port in _DB_PORTS:
                        findings.append(
                            _make_config_finding(
                                "compose-db-exposed-all-interfaces",
                                norm,
                                idx,
                                content,
                                f"DB port {container_port} binds to 0.0.0.0 ({mapping}).",
                                f'Bind to "127.0.0.1:{parts[1]}:{container_port}".',
                                mapping,
                            )
                        )

    return findings
