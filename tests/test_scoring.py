"""Unit tests for the PipeGuard Security & Quality scoring engine."""

from app.scanners.common import is_test_or_docs_path
from app.schemas.scan import FindingItem
from app.services.scoring import (
    MAX_PENALTY_PER_RULE,
    MAX_QUALITY_IMPACT_ON_SECURITY,
    apply_library_downgrades,
    calculate_score,
    grade_for_score,
)
from app.services.stack_detector import is_library_repo


def _make_finding(
    rule_id: str,
    severity: str,
    category: str = "security",
    in_test_or_docs: bool = False,
) -> FindingItem:
    return FindingItem(
        scanner_type="secret" if category == "security" else "python_quality",
        rule_id=rule_id,
        severity=severity,  # type: ignore[arg-type]
        category=category,  # type: ignore[arg-type]
        file_path="tests/test_x.py" if in_test_or_docs else "app.py",
        line_number=1,
        in_test_or_docs=in_test_or_docs,
        description="test",
        fix_suggestion="fix",
    )


def test_clean_repo_scores_100_grade_a():
    """Zero findings yields Security 100 / Quality 100 and grade A."""
    res = calculate_score([])
    assert res.score == 100
    assert res.security_score == 100
    assert res.quality_score == 100
    assert res.grade == "A"
    assert res.critical_count == 0
    assert res.top_reasons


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


def test_quality_score_split_and_capped_impact():
    """Quality findings lower quality_score independently and affect security by <= 5 pts."""
    many_quality = [_make_finding(f"py-q-{i}", "medium", category="bug/quality") for i in range(25)]
    res = calculate_score(many_quality)
    assert res.security_score == 100
    assert res.quality_score < 20
    assert res.quality_impact <= MAX_QUALITY_IMPACT_ON_SECURITY
    assert res.score == 100 - res.quality_impact
    assert res.grade == "A"


def test_only_low_and_medium_findings_cannot_score_below_60():
    """A repository with only low/medium findings stays >= 60."""
    findings = [_make_finding(f"med-{i}", "medium") for i in range(15)]
    res = calculate_score(findings)
    assert res.score >= 60
    assert res.grade in {"A", "B", "C"}


def test_real_critical_finding_drops_score_below_40():
    """Leaked AWS key, private key, committed .env, or curl|sh can drop score below 40."""
    for rule in (
        "aws-access-key-id",
        "private-key-header",
        "config-committed-env-file",
        "dockerfile-curl-pipe-sh",
    ):
        res = calculate_score([_make_finding(rule, "critical")])
        assert res.score < 40, f"{rule} should drop score below 40, got {res.score}"
        assert res.grade == "F"


def test_tests_docs_scripts_downgraded_to_25_percent_and_classified():
    """tests, docs, examples, fixtures, benchmarks, scripts count <= 25% penalty."""
    for path in (
        "tests/a.py",
        "docs/b.py",
        "examples/c.py",
        "fixtures/d.py",
        "benchmarks/e.py",
        "scripts/f.py",
    ):
        assert is_test_or_docs_path(path) is True

    # 1 high finding (normal -10) in tests -> at most 3 pts (ceil(10 * 0.25))
    res = calculate_score([_make_finding("python-sql-injection", "high", in_test_or_docs=True)])
    assert res.score >= 97


def test_library_repo_detection_and_downgrade():
    """Library repos downgrade framework-normal findings by one level with label."""
    lib_files = [
        ("pyproject.toml", "[project]\nname='mylib'\n"),
        ("src/mylib/__init__.py", ""),
        ("src/mylib/config.py", "pass"),
    ]
    app_files = lib_files + [("Dockerfile", "FROM python:3.12-slim\n")]
    assert is_library_repo(lib_files) is True
    assert is_library_repo(app_files) is False

    raw = [_make_finding("python-eval-exec", "critical")]
    downgraded = apply_library_downgrades(raw, library_repo=True)
    assert downgraded[0].severity == "high"
    assert "common in libraries, review manually" in (downgraded[0].note or "")

    # Library scoring caps library-normal rule at 5 points
    res = calculate_score(downgraded, is_library_repo=True)
    assert res.score >= 95
    assert res.top_reasons
