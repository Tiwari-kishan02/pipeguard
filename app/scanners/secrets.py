"""Data-driven secret detection engine with Shannon entropy analysis and masking."""

import json
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.rules.catalog import get_rule_meta
from app.scanners.common import is_test_or_docs_path, make_fingerprint
from app.schemas.scan import FindingItem, Severity

_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "secret_rules.json"

_PLACEHOLDER_MARKERS = (
    "changeme",
    "change-me",
    "example",
    "placeholder",
    "your_",
    "your-",
    "dummy",
    "sample",
    "replace",
    "insert",
    "test_password",
    "password123",
    "****",
    "not-a-secret",
    "not_a_secret",
    "mysecret",
    "my-secret",
    "hunter2",
    "foobar",
    "fake_",
    "mock_",
    "dev-only",
    "dev_only",
    "testing",
    "insecure",
    "secret-key",
    "secret_key",
    "123456789",
    "abcdefgh",
    "the-secret",
    "secretkey",
    "very-secret",
    "topsecret",
)

_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PWD|CREDENTIAL|AUTH)[A-Z0-9_]*\b\s*[:=]\s*["']([A-Za-z0-9+/=_\-!@#$%^&*]{20,200})["']"""
)


@dataclass(frozen=True)
class SecretRule:
    """Compiled secret detection rule loaded from JSON."""

    rule_id: str
    description: str
    severity: Severity
    pattern: re.Pattern[str]
    group: int
    fix_suggestion: str


def mask_secret(secret: str) -> str:
    """Mask a detected secret, retaining at most the first 4 characters."""
    cleaned = secret.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"{cleaned[:4]}****"


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits per character) for a string."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


@lru_cache
def load_secret_rules() -> tuple[SecretRule, ...]:
    """Load and compile data-driven secret detection rules from disk."""
    raw_rules = json.loads(_RULES_PATH.read_text(encoding="utf-8"))
    compiled: list[SecretRule] = []
    for item in raw_rules:
        compiled.append(
            SecretRule(
                rule_id=item["rule_id"],
                description=item["description"],
                severity=item["severity"],
                pattern=re.compile(item["pattern"]),
                group=int(item.get("group", 1)),
                fix_suggestion=item["fix_suggestion"],
            )
        )
    return tuple(compiled)


def _is_placeholder(candidate: str) -> bool:
    """Filter obvious placeholders, template variables, and file paths."""
    lower = candidate.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    if candidate.startswith(("${", "{{", "<", "env.", "process.env")):
        return True
    if "://" in candidate or candidate.startswith("/"):
        return True
    return False


def _has_mixed_classes(value: str) -> bool:
    """Check whether a high-entropy candidate contains multiple character classes."""
    classes = sum(
        [
            any(c.islower() for c in value),
            any(c.isupper() for c in value),
            any(c.isdigit() for c in value),
            any(not c.isalnum() for c in value),
        ]
    )
    return classes >= 3


def scan_text_for_secrets(
    file_path: str,
    content: str,
    rules: tuple[SecretRule, ...] | None = None,
) -> list[FindingItem]:
    """Scan text content line-by-line for known secret patterns and high entropy."""
    active_rules = rules if rules is not None else load_secret_rules()
    findings: list[FindingItem] = []
    seen: set[tuple[int, str]] = set()

    # Skip lockfiles
    lower_path = file_path.lower()
    is_lockfile = lower_path.endswith(("package-lock.json", "poetry.lock", "yarn.lock", "uv.lock"))
    if is_lockfile:
        return findings

    in_tests = is_test_or_docs_path(file_path)

    for line_no, line in enumerate(content.splitlines(), start=1):
        if not line.strip() or len(line) > 2000:
            continue

        matched_this_line = False
        for rule in active_rules:
            match = rule.pattern.search(line)
            if not match:
                continue
            try:
                raw_value = match.group(rule.group)
            except IndexError:
                raw_value = match.group(0)

            if rule.rule_id == "generic-password-config":
                if _is_placeholder(raw_value):
                    continue
                if in_tests:
                    continue

            key = (line_no, rule.rule_id)
            if key in seen:
                continue
            seen.add(key)
            matched_this_line = True
            meta = get_rule_meta(rule.rule_id)
            masked = mask_secret(raw_value)
            sev: Severity = "low" if in_tests else rule.severity
            note = (
                "Located in tests/docs/examples — downgraded to low severity." if in_tests else None
            )
            findings.append(
                FindingItem(
                    scanner_type="secret",
                    rule_id=rule.rule_id,
                    severity=sev,
                    category="security",
                    cwe=meta.cwe,
                    owasp=meta.owasp,
                    file_path=file_path,
                    line_number=line_no,
                    masked_preview=masked,
                    code_snippet=None,  # NEVER store raw secret-bearing lines
                    autofix_available=False,
                    in_test_or_docs=in_tests,
                    note=note,
                    fingerprint=make_fingerprint(rule.rule_id, file_path, line_no, masked),
                    description=rule.description,
                    fix_suggestion=rule.fix_suggestion,
                )
            )

        if not matched_this_line and not in_tests:
            entropy_match = _ENTROPY_ASSIGNMENT_RE.search(line)
            if entropy_match:
                candidate = entropy_match.group(1)
                if (
                    not _is_placeholder(candidate)
                    and _has_mixed_classes(candidate)
                    and shannon_entropy(candidate) >= 4.5
                ):
                    key = (line_no, "high-entropy-secret")
                    if key not in seen:
                        seen.add(key)
                        meta = get_rule_meta("high-entropy-secret")
                        masked = mask_secret(candidate)
                        findings.append(
                            FindingItem(
                                scanner_type="secret",
                                rule_id="high-entropy-secret",
                                severity="medium",
                                category="security",
                                cwe=meta.cwe,
                                owasp=meta.owasp,
                                file_path=file_path,
                                line_number=line_no,
                                masked_preview=masked,
                                code_snippet=None,  # NEVER store raw secret-bearing lines
                                autofix_available=False,
                                in_test_or_docs=False,
                                fingerprint=make_fingerprint(
                                    "high-entropy-secret", file_path, line_no, masked
                                ),
                                description="High-entropy string assigned to credential variable",
                                fix_suggestion=(
                                    "Verify if this is a live secret; if so, rotate it and load "
                                    "from environment variables."
                                ),
                            )
                        )

    return findings
