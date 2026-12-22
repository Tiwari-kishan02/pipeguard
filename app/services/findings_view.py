"""Helpers for grouping, filtering, prioritizing, and explaining findings in templates."""

import json
from dataclasses import dataclass

from app.models.finding import Finding
from app.models.scan import Scan
from app.rules.catalog import get_rule_meta

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class FindingGroup:
    """Repeated findings grouped under one rule_id for clean expandable display."""

    rule_id: str
    title: str
    severity: str
    category: str
    cwe: str | None
    owasp: str | None
    autofix_available: bool
    beginner_explanation: str
    bad_example: str
    good_example: str
    fix_suggestion: str
    occurrences: list[Finding]
    has_test_or_docs_only: bool


def parse_json_list(raw: str | None) -> list:
    """Safely decode a JSON list column."""
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def build_findings_view(
    scan: Scan | None,
    severity: str = "all",
    category: str = "all",
    file_query: str = "",
) -> dict[str, object]:
    """Filter, group, and prioritize findings for repo/demo/HTMX partial templates."""
    if scan is None:
        return {
            "findings": [],
            "groups": [],
            "fix_first": [],
            "deductions": [],
            "detected_stack": [],
            "active_severity": severity,
            "active_category": category,
            "file_query": file_query,
            "autofix_count": 0,
        }

    all_findings = list(scan.findings)
    filtered = all_findings
    if severity in {"critical", "high", "medium", "low", "info"}:
        filtered = [f for f in filtered if f.severity == severity]
    if category in {"security", "dependency", "config", "bug/quality"}:
        filtered = [f for f in filtered if f.category == category]
    fq = file_query.strip().lower()
    if fq:
        filtered = [f for f in filtered if fq in f.file_path.lower()]

    grouped_map: dict[str, list[Finding]] = {}
    for f in filtered:
        grouped_map.setdefault(f.rule_id, []).append(f)

    groups: list[FindingGroup] = []
    for rule_id, items in grouped_map.items():
        items.sort(key=lambda x: (_SEV_RANK.get(x.severity, 9), x.file_path, x.line_number or 0))
        top = items[0]
        meta = get_rule_meta(rule_id)
        groups.append(
            FindingGroup(
                rule_id=rule_id,
                title=meta.title,
                severity=top.severity,
                category=top.category or meta.category,
                cwe=top.cwe or meta.cwe,
                owasp=top.owasp or meta.owasp,
                autofix_available=any(i.autofix_available for i in items),
                beginner_explanation=meta.beginner_explanation,
                bad_example=meta.bad_example,
                good_example=meta.good_example,
                fix_suggestion=top.fix_suggestion,
                occurrences=items,
                has_test_or_docs_only=all(i.in_test_or_docs for i in items),
            )
        )

    groups.sort(
        key=lambda g: (
            _SEV_RANK.get(g.severity, 9),
            0 if g.autofix_available else 1,
            -len(g.occurrences),
            g.rule_id,
        )
    )

    # Prioritised top-5 "Fix these first" (across entire scan, preferring severe + easy autofix)
    prod_groups = [g for g in groups if not g.has_test_or_docs_only]
    fix_first = (prod_groups or groups)[:5]
    autofix_count = sum(1 for f in all_findings if f.autofix_available and not f.in_test_or_docs)

    return {
        "findings": filtered,
        "groups": groups,
        "fix_first": fix_first,
        "deductions": parse_json_list(scan.score_breakdown_json),
        "detected_stack": parse_json_list(scan.detected_stack),
        "active_severity": severity,
        "active_category": category,
        "file_query": file_query,
        "autofix_count": autofix_count,
    }
