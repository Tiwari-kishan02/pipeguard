"""Security scoring and grading engine with transparent deduction breakdown."""

from app.schemas.scan import FindingItem, ScoreBreakdown, ScoreDeduction, Severity

SEVERITY_PENALTY: dict[Severity, int] = {
    "critical": 20,
    "high": 10,
    "medium": 5,
    "low": 2,
    "info": 0,
}

# Category caps prevent one noisy rule category (e.g., many low quality hints)
# from dragging a healthy library repo to Grade F.
MAX_PENALTY_PER_RULE = 30
MAX_PENALTY_QUALITY_TOTAL = 6
MAX_PENALTY_CONFIG_HYGIENE_RULE = 6
MAX_PENALTY_TEST_OR_DOCS_TOTAL = 4

# Rules representing real leaked production credentials — extra heavy floor penalty
_LEAKED_KEY_RULES = frozenset(
    {
        "aws-access-key-id",
        "aws-secret-access-key",
        "github-token",
        "slack-token",
        "stripe-live-key",
        "private-key-header",
    }
)


def grade_for_score(score: int) -> str:
    """Convert a numeric 0-100 score into a letter grade A-F."""
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def calculate_score(findings: list[FindingItem]) -> ScoreBreakdown:
    """Calculate security score (0-100), grade, severity counts, and deduction trace."""
    counts: dict[Severity, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    raw_by_rule: dict[str, int] = {}
    occ_by_rule: dict[str, int] = {}
    cat_by_rule: dict[str, str] = {}
    sev_by_rule: dict[str, str] = {}
    test_docs_by_rule: dict[str, int] = {}

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    has_live_leaked_key = False

    for finding in findings:
        counts[finding.severity] += 1
        rid = finding.rule_id
        occ_by_rule[rid] = occ_by_rule.get(rid, 0) + 1
        cat_by_rule.setdefault(rid, finding.category)
        if rid not in sev_by_rule or sev_rank[finding.severity] < sev_rank[sev_by_rule[rid]]:
            sev_by_rule[rid] = finding.severity

        weight = SEVERITY_PENALTY[finding.severity]
        if finding.in_test_or_docs:
            test_docs_by_rule[rid] = test_docs_by_rule.get(rid, 0) + min(weight, 2)
        else:
            if finding.category == "bug/quality":
                weight = min(weight, 1)
            raw_by_rule[rid] = raw_by_rule.get(rid, 0) + weight
            if rid in _LEAKED_KEY_RULES:
                has_live_leaked_key = True

    deductions: list[ScoreDeduction] = []
    quality_total = 0
    test_docs_total = 0

    for rid in sorted(occ_by_rule.keys()):
        cat = cat_by_rule[rid]
        sev = sev_by_rule[rid]
        occ = occ_by_rule[rid]
        raw_prod = raw_by_rule.get(rid, 0)
        raw_td = test_docs_by_rule.get(rid, 0)
        raw = raw_prod + raw_td

        applied = 0
        if raw_prod > 0:
            cap = MAX_PENALTY_PER_RULE
            if cat == "config" and sev in {"low", "medium"}:
                cap = MAX_PENALTY_CONFIG_HYGIENE_RULE
            prod_applied = min(cap, raw_prod)
            if cat == "bug/quality":
                remaining_q = max(0, MAX_PENALTY_QUALITY_TOTAL - quality_total)
                prod_applied = min(prod_applied, remaining_q)
                quality_total += prod_applied
            applied += prod_applied

        if raw_td > 0:
            remaining_td = max(0, MAX_PENALTY_TEST_OR_DOCS_TOTAL - test_docs_total)
            td_applied = min(raw_td, remaining_td)
            test_docs_total += td_applied
            applied += td_applied

        if applied > 0 or raw > 0:
            deductions.append(
                ScoreDeduction(
                    rule_id=rid,
                    category=cat,
                    severity=sev,
                    occurrences=occ,
                    raw_penalty=raw,
                    applied_penalty=applied,
                    capped=applied < raw,
                )
            )

    deductions.sort(key=lambda d: (-d.applied_penalty, d.rule_id))
    total_penalty = sum(d.applied_penalty for d in deductions)
    score = max(0, 100 - total_penalty)

    # Guarantee a real leaked credential in production code never hides behind a high grade
    if has_live_leaked_key and score > 59:
        score = 59

    return ScoreBreakdown(
        score=score,
        grade=grade_for_score(score),  # type: ignore[arg-type]
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        info_count=counts["info"],
        deductions=deductions,
    )
