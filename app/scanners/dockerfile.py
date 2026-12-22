"""Dockerfile security scanner implementing 8 DevSecOps best-practice checks."""

import re
from pathlib import PurePosixPath

from app.rules.catalog import get_rule_meta
from app.scanners.common import make_fingerprint
from app.schemas.scan import FindingItem

_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
_ADD_RE = re.compile(r"^\s*ADD\s+", re.IGNORECASE)
_EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(.+)", re.IGNORECASE)
_ENV_ARG_RE = re.compile(r"^\s*(?:ENV|ARG)\s+(.+)", re.IGNORECASE)
_HEALTHCHECK_RE = re.compile(r"^\s*HEALTHCHECK\b", re.IGNORECASE)
_RUN_RE = re.compile(r"^\s*RUN\s+(.+)", re.IGNORECASE)

_CURL_PIPE_RE = re.compile(
    r"(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|ash)\b",
    re.IGNORECASE,
)
_SECRET_VAR_RE = re.compile(
    r"\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*(?:=|\s)\s*(\S+)",
    re.IGNORECASE,
)
_APT_INSTALL_RE = re.compile(r"\bapt-get\s+install\b", re.IGNORECASE)
_NO_RECOMMENDS_RE = re.compile(r"--no-install-recommends\b", re.IGNORECASE)
_APT_CLEAN_RE = re.compile(r"/var/lib/apt/lists/\*", re.IGNORECASE)


def is_dockerfile(rel_path: str) -> bool:
    """Return True if path looks like a Dockerfile."""
    name = PurePosixPath(rel_path).name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _join_logical_lines(content: str) -> list[tuple[int, str]]:
    """Join backslash-continued Dockerfile instructions while tracking start line number."""
    logical: list[tuple[int, str]] = []
    buffer = ""
    start_line = 1

    for idx, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx

        if stripped.startswith("#") and buffer:
            continue

        if raw_line.rstrip().endswith("\\"):
            buffer += raw_line.rstrip()[:-1] + " "
        else:
            buffer += raw_line
            logical.append((start_line, buffer.strip()))
            buffer = ""

    if buffer.strip():
        logical.append((start_line, buffer.strip()))

    return logical


def scan_dockerfile(file_path: str, content: str) -> list[FindingItem]:
    """Run all 8 security checks against a Dockerfile."""
    findings: list[FindingItem] = []
    instructions = _join_logical_lines(content)
    if not instructions:
        return findings

    stage_aliases: set[str] = set()
    last_user: tuple[int, str] | None = None
    has_healthcheck = False

    for line_no, stmt in instructions:
        from_match = _FROM_RE.match(stmt)
        if from_match:
            image = from_match.group(1)
            alias = from_match.group(2)
            if alias:
                stage_aliases.add(alias.lower())

            image_lower = image.lower()
            if image_lower != "scratch" and image_lower not in stage_aliases:
                # Check tag (ignore digest-pinned images like image@sha256:...)
                image_no_digest = image.split("@", 1)[0]
                last_segment = image_no_digest.rsplit("/", 1)[-1]
                if ":" not in last_segment or last_segment.lower().endswith(":latest"):
                    findings.append(
                        FindingItem(
                            scanner_type="dockerfile",
                            rule_id="dockerfile-latest-tag",
                            severity="medium",
                            file_path=file_path,
                            line_number=line_no,
                            masked_preview=image[:80],
                            description=(
                                f"Base image '{image}' uses :latest or omits an explicit tag."
                            ),
                            fix_suggestion=(
                                "Pin the base image to an immutable version tag or SHA256 digest."
                            ),
                        )
                    )
            continue

        user_match = _USER_RE.match(stmt)
        if user_match:
            last_user = (line_no, user_match.group(1).strip())
            continue

        if _HEALTHCHECK_RE.match(stmt):
            has_healthcheck = True
            continue

        if _ADD_RE.match(stmt):
            findings.append(
                FindingItem(
                    scanner_type="dockerfile",
                    rule_id="dockerfile-add-instead-of-copy",
                    severity="low",
                    file_path=file_path,
                    line_number=line_no,
                    masked_preview="ADD ...",
                    description="ADD instruction used instead of COPY.",
                    fix_suggestion=(
                        "Prefer COPY for local files to avoid implicit archive extraction "
                        "or remote fetches."
                    ),
                )
            )
            continue

        expose_match = _EXPOSE_RE.match(stmt)
        if expose_match:
            ports = expose_match.group(1).split()
            for port in ports:
                port_num = port.split("/", 1)[0].strip()
                if port_num == "22":
                    findings.append(
                        FindingItem(
                            scanner_type="dockerfile",
                            rule_id="dockerfile-expose-ssh",
                            severity="high",
                            file_path=file_path,
                            line_number=line_no,
                            masked_preview="EXPOSE 22",
                            description="Container exposes SSH port 22.",
                            fix_suggestion=(
                                "Remove EXPOSE 22 and avoid running an SSH daemon in containers."
                            ),
                        )
                    )
                    break
            continue

        env_arg_match = _ENV_ARG_RE.match(stmt)
        if env_arg_match:
            body = env_arg_match.group(1)
            sec_match = _SECRET_VAR_RE.search(body)
            if sec_match:
                var_name = sec_match.group(1)
                raw_val = sec_match.group(2).strip("\"'")
                if not raw_val.startswith("$"):
                    masked = f"{raw_val[:4]}****" if len(raw_val) > 4 else "****"
                    preview = f"{var_name}={masked}"
                    findings.append(
                        FindingItem(
                            scanner_type="dockerfile",
                            rule_id="dockerfile-secret-in-env-arg",
                            severity="critical",
                            file_path=file_path,
                            line_number=line_no,
                            masked_preview=preview,
                            description=(
                                f"Potential secret '{var_name}' hardcoded in ENV/ARG instruction."
                            ),
                            fix_suggestion=(
                                "Pass secrets at runtime via environment injection or "
                                "BuildKit --mount=type=secret."
                            ),
                        )
                    )
            continue

        run_match = _RUN_RE.match(stmt)
        if run_match:
            cmd = run_match.group(1)
            if _CURL_PIPE_RE.search(cmd):
                findings.append(
                    FindingItem(
                        scanner_type="dockerfile",
                        rule_id="dockerfile-curl-pipe-sh",
                        severity="critical",
                        file_path=file_path,
                        line_number=line_no,
                        masked_preview="curl/wget | sh",
                        description=(
                            "Remote script piped directly into shell inside RUN instruction."
                        ),
                        fix_suggestion=(
                            "Download the script, verify its checksum or GPG signature, "
                            "then execute it."
                        ),
                    )
                )

            if _APT_INSTALL_RE.search(cmd):
                missing_no_recommends = not _NO_RECOMMENDS_RE.search(cmd)
                missing_clean = not _APT_CLEAN_RE.search(cmd)
                if missing_no_recommends or missing_clean:
                    missing_parts: list[str] = []
                    if missing_no_recommends:
                        missing_parts.append("--no-install-recommends")
                    if missing_clean:
                        missing_parts.append("rm -rf /var/lib/apt/lists/*")
                    missing_str = ", ".join(missing_parts)
                    findings.append(
                        FindingItem(
                            scanner_type="dockerfile",
                            rule_id="dockerfile-apt-get-hygiene",
                            severity="low",
                            file_path=file_path,
                            line_number=line_no,
                            masked_preview="apt-get install",
                            description=(
                                f"apt-get install missing hygiene best practices ({missing_str})."
                            ),
                            fix_suggestion=(
                                "Use 'apt-get install -y --no-install-recommends ... "
                                "&& rm -rf /var/lib/apt/lists/*'."
                            ),
                        )
                    )

    if last_user is None or last_user[1].lower() in {"root", "0"}:
        findings.append(
            FindingItem(
                scanner_type="dockerfile",
                rule_id="dockerfile-root-user",
                severity="high",
                file_path=file_path,
                line_number=last_user[0] if last_user else 1,
                masked_preview=f"USER {last_user[1]}" if last_user else "No USER",
                description="Container runs as root (no non-root USER instruction).",
                fix_suggestion=(
                    "Create a dedicated non-root user and switch to it with USER <username>."
                ),
            )
        )

    if not has_healthcheck:
        findings.append(
            FindingItem(
                scanner_type="dockerfile",
                rule_id="dockerfile-missing-healthcheck",
                severity="low",
                file_path=file_path,
                line_number=1,
                masked_preview="No HEALTHCHECK",
                description="Dockerfile does not define a HEALTHCHECK instruction.",
                fix_suggestion=(
                    "Add a HEALTHCHECK CMD instruction so orchestrators detect unhealthy apps."
                ),
            )
        )

    # Enrich Dockerfile findings with catalog metadata (category, CWE, OWASP, autofix)
    enriched: list[FindingItem] = []
    for item in findings:
        meta = get_rule_meta(item.rule_id)
        enriched.append(
            item.model_copy(
                update={
                    "category": "config",
                    "cwe": meta.cwe,
                    "owasp": meta.owasp,
                    "autofix_available": meta.autofix_available,
                    "fingerprint": make_fingerprint(
                        item.rule_id, item.file_path, item.line_number, item.masked_preview
                    ),
                }
            )
        )
    return enriched
