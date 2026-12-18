"""Security scoring and grading engine."""

from app.schemas.scan import FindingItem, ScoreBreakdown, Severity

SEVERITY_PENALTY: dict[Severity, int] = {
    "critical": 20,
    "high": 10,
    "medium": 5,
    "low": 2,
}

# Cap penalty per distinct rule_id so one noisy rule cannot dominate the score
MAX_PENALTY_PER_RULE = 30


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
    """Calculate security score (0-100), grade, and severity counts."""
    counts: dict[Severity, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    penalty_by_rule: dict[str, int] = {}

    for finding in findings:
        counts[finding.severity] += 1
        weight = SEVERITY_PENALTY[finding.severity]
        current = penalty_by_rule.get(finding.rule_id, 0)
        penalty_by_rule[finding.rule_id] = min(MAX_PENALTY_PER_RULE, current + weight)

    total_penalty = sum(penalty_by_rule.values())
    score = max(0, 100 - total_penalty)

    return ScoreBreakdown(
        score=score,
        grade=grade_for_score(score),  # type: ignore[arg-type]
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
    )
