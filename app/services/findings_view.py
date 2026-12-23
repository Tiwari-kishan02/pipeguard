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
    is_secret_exposure: bool = False


def parse_json_list(raw: str | None) -> list:
    """Safely decode a JSON list column."""
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def parse_score_breakdown(raw: str | None, fallback_score: int | None = None) -> dict:
    """Decode score_breakdown_json supporting both v1 (list) and v2 (dict) shapes."""
    default = {
        "security_score": fallback_score if fallback_score is not None else 100,
        "quality_score": 100,
        "quality_impact": 0,
        "is_library_repo": False,
        "top_reasons": [],
        "deductions": [],
    }
    if not raw:
        return default
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return default
    if isinstance(data, list):
        default["deductions"] = data
        return default
    if isinstance(data, dict):
        return {
            "security_score": data.get("security_score", default["security_score"]),
            "quality_score": data.get("quality_score", 100),
            "quality_impact": data.get("quality_impact", 0),
            "is_library_repo": bool(data.get("is_library_repo", False)),
            "top_reasons": data.get("top_reasons") or [],
            "deductions": data.get("deductions") or [],
        }
    return default


def _build_groups(items_list: list[Finding]) -> list[FindingGroup]:
    grouped_map: dict[str, list[Finding]] = {}
    for f in items_list:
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
                is_secret_exposure=any(
                    i.scanner_type == "secrets" or i.rule_id == "config-committed-env-file"
                    for i in items
                ),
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
    return groups


def build_findings_view(
    scan: Scan | None,
    severity: str = "all",
    category: str = "all",
    file_query: str = "",
) -> dict[str, object]:
    """Filter, group (separating tests/docs/examples), and prioritize findings."""
    if scan is None:
        return {
            "findings": [],
            "groups": [],
            "prod_groups": [],
            "test_docs_groups": [],
            "test_docs_count": 0,
            "fix_first": [],
            "deductions": [],
            "score_meta": parse_score_breakdown(None),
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

    prod_items = [f for f in filtered if not f.in_test_or_docs]
    td_items = [f for f in filtered if f.in_test_or_docs]

    prod_groups = _build_groups(prod_items)
    test_docs_groups = _build_groups(td_items)
    groups = prod_groups + test_docs_groups

    fix_first = prod_groups[:5] or test_docs_groups[:5]
    autofix_count = sum(1 for f in all_findings if f.autofix_available and not f.in_test_or_docs)
    score_meta = parse_score_breakdown(scan.score_breakdown_json, fallback_score=scan.score)

    return {
        "findings": filtered,
        "groups": groups,
        "prod_groups": prod_groups,
        "test_docs_groups": test_docs_groups,
        "test_docs_count": len(td_items),
        "fix_first": fix_first,
        "deductions": score_meta["deductions"],
        "score_meta": score_meta,
        "detected_stack": parse_json_list(scan.detected_stack),
        "active_severity": severity,
        "active_category": category,
        "file_query": file_query,
        "autofix_count": autofix_count,
    }
