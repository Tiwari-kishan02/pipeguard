"""Frontend HTML/JS basic static security scanner."""

import re

from app.rules.catalog import get_rule_meta
from app.scanners.common import is_test_or_docs_path, make_fingerprint, make_snippet
from app.schemas.scan import FindingItem

_INNERHTML_RE = re.compile(
    r"\.(?:innerHTML|outerHTML)\s*=\s*(?!['\"]\s*['\"])|document\.write\s*\("
)
_JS_EVAL_RE = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")
_LOCALSTORAGE_TOKEN_RE = re.compile(
    r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth|secret|session)[^'\"]*['\"]",
    re.IGNORECASE,
)
_INLINE_HANDLER_DYNAMIC_RE = re.compile(
    r"""\bon(?:click|error|load|change|submit|mouseover|keyup|keydown)\s*=\s*["'][^"']*(?:\{\{|\$\{)[^"']*["']""",
    re.IGNORECASE,
)
_EXTERNAL_SCRIPT_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["'](https://[^"']+)["'][^>]*>""",
    re.IGNORECASE,
)
_MIXED_CONTENT_RE = re.compile(
    r"""<(?:script|link|img)\b[^>]*\b(?:src|href)\s*=\s*["'](http://(?!localhost|127\.0\.0\.1)[^"']+)["']""",
    re.IGNORECASE,
)


def _make_fe_finding(
    rule_id: str,
    file_path: str,
    line_no: int,
    content: str,
    description: str,
    fix_suggestion: str,
    preview: str | None = None,
) -> FindingItem:
    meta = get_rule_meta(rule_id)
    in_tests = is_test_or_docs_path(file_path)
    return FindingItem(
        scanner_type="frontend",
        rule_id=rule_id,
        severity="low" if in_tests else meta.severity,  # type: ignore[arg-type]
        category="security",
        cwe=meta.cwe,
        owasp=meta.owasp,
        file_path=file_path,
        line_number=line_no,
        masked_preview=preview,
        code_snippet=make_snippet(content, line_no),
        autofix_available=False,
        in_test_or_docs=in_tests,
        note="Located in tests/docs/examples." if in_tests else None,
        fingerprint=make_fingerprint(rule_id, file_path, line_no, preview),
        description=description,
        fix_suggestion=fix_suggestion,
    )


def scan_frontend_file(file_path: str, content: str) -> list[FindingItem]:
    """Scan HTML/JS/TS/JSX/TSX files for basic client-side security issues."""
    lower = file_path.lower()
    is_html = lower.endswith((".html", ".htm", ".jinja", ".jinja2"))
    is_js = lower.endswith((".js", ".mjs", ".ts", ".jsx", ".tsx"))
    if not (is_html or is_js) or lower.endswith(".min.js"):
        return []

    findings: list[FindingItem] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        if len(line) > 2000:
            continue

        if is_js or "<script" in line.lower() or "innerHTML" in line or "eval(" in line:
            if _INNERHTML_RE.search(line):
                findings.append(
                    _make_fe_finding(
                        "frontend-innerhtml-xss",
                        file_path,
                        idx,
                        content,
                        "Dynamic HTML assignment via innerHTML/outerHTML or document.write().",
                        "Use textContent or createElement(); sanitize rich HTML with DOMPurify.",
                        "innerHTML / document.write",
                    )
                )
            if _JS_EVAL_RE.search(line) and not line.strip().startswith(("//", "*")):
                findings.append(
                    _make_fe_finding(
                        "frontend-js-eval",
                        file_path,
                        idx,
                        content,
                        "Dynamic JS execution via eval() or new Function().",
                        "Use JSON.parse() or explicit functions instead of eval().",
                        "eval()",
                    )
                )
            if _LOCALSTORAGE_TOKEN_RE.search(line):
                findings.append(
                    _make_fe_finding(
                        "frontend-localstorage-token",
                        file_path,
                        idx,
                        content,
                        "Authentication token stored in browser localStorage/sessionStorage.",
                        "Prefer server-issued HttpOnly, Secure, SameSite=Lax cookies.",
                        "localStorage token",
                    )
                )

        if is_html:
            if _INLINE_HANDLER_DYNAMIC_RE.search(line):
                findings.append(
                    _make_fe_finding(
                        "frontend-inline-event-handler",
                        file_path,
                        idx,
                        content,
                        "Inline HTML event handler interpolates dynamic template data.",
                        "Pass data via data-* attributes and addEventListener().",
                        "inline event handler",
                    )
                )
            for m in _EXTERNAL_SCRIPT_RE.finditer(line):
                tag = m.group(0)
                if "integrity=" not in tag.lower():
                    findings.append(
                        _make_fe_finding(
                            "frontend-missing-sri",
                            file_path,
                            idx,
                            content,
                            f"External script '{m.group(1)[:50]}' lacks integrity= (SRI).",
                            "Pin CDN version and add integrity= and crossorigin='anonymous'.",
                            "missing SRI",
                        )
                    )
            mm = _MIXED_CONTENT_RE.search(line)
            if mm:
                findings.append(
                    _make_fe_finding(
                        "frontend-mixed-content",
                        file_path,
                        idx,
                        content,
                        f"Mixed content HTTP URL referenced: {mm.group(1)[:60]}",
                        "Switch the resource URL to https://.",
                        "http:// resource",
                    )
                )

    return findings
