"""Unit tests for the PipeGuard scoring engine."""

from app.schemas.scan import FindingItem
from app.services.scoring import MAX_PENALTY_PER_RULE, calculate_score, grade_for_score


def _make_finding(rule_id: str, severity: str) -> FindingItem:
    return FindingItem(
        scanner_type="secret",
        rule_id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        file_path="app.py",
        line_number=1,
        description="test",
        fix_suggestion="fix",
    )


def test_clean_repo_scores_100_grade_a():
    """Zero findings yields score 100 and grade A."""
    res = calculate_score([])
    assert res.score == 100
    assert res.grade == "A"
    assert res.critical_count == 0


def test_severity_penalties_and_grade_thresholds():
    """Verify deductions for critical/high/medium/low and grade boundaries."""
    findings = [
        _make_finding("r1", "critical"),  # -20
        _make_finding("r2", "high"),  # -10
        _make_finding("r3", "medium"),  # -5
        _make_finding("r4", "low"),  # -2
    ]
    res = calculate_score(findings)
    assert res.score == 63
    assert res.grade == "C"
    assert grade_for_score(90) == "A"
    assert grade_for_score(89) == "B"
    assert grade_for_score(75) == "B"
    assert grade_for_score(59) == "D"
    assert grade_for_score(39) == "F"


def test_per_rule_penalty_cap_prevents_domination():
    """Repeated findings of the same rule are capped at MAX_PENALTY_PER_RULE."""
    noisy_findings = [_make_finding("jwt-token", "high") for _ in range(10)]
    res = calculate_score(noisy_findings)
    assert res.score == 100 - MAX_PENALTY_PER_RULE
    assert res.high_count == 10


def test_score_minimum_is_zero():
    """Score never drops below 0 even with many distinct critical findings."""
    findings = [_make_finding(f"crit-{i}", "critical") for i in range(10)]
    res = calculate_score(findings)
    assert res.score == 0
    assert res.grade == "F"
