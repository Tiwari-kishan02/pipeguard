"""Security & Quality scoring engine with library-awareness and transparent breakdown."""

import math

from app.schemas.scan import FindingItem, ScoreBreakdown, ScoreDeduction, Severity

SEVERITY_PENALTY: dict[Severity, int] = {
    "critical": 20,
    "high": 10,
    "medium": 5,
    "low": 2,
    "info": 0,
}

_DOWNGRADE_ONE: dict[Severity, Severity] = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "low",
    "info": "info",
}

LIBRARY_NORMAL_RULES = frozenset(
    {
        "python-eval-exec",
        "python-jinja-xss",
        "python-command-injection",
        "python-weak-hash",
        "python-unsafe-pickle",
    }
)

# Real critical exploit/secret rules that can pull a repository below 40
SEVERE_CRITICAL_RULES = frozenset(
    {
        "aws-access-key-id",
        "aws-secret-access-key",
        "github-token",
        "slack-token",
        "stripe-live-key",
        "private-key-header",
        "config-committed-env-file",
        "dockerfile-curl-pipe-sh",
    }
)

MAX_PENALTY_PER_RULE = 30
MAX_QUALITY_IMPACT_ON_SECURITY = 5
MAX_PENALTY_CONFIG_HYGIENE_RULE = 5
MAX_PENALTY_TEST_OR_DOCS_TOTAL = 3
MAX_PENALTY_LIBRARY_NORMAL_RULE = 4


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


def apply_library_downgrades(
    findings: list[FindingItem],
    library_repo: bool,
) -> list[FindingItem]:
    """Downgrade framework-normal findings by one severity level in library/framework repos."""
    if not library_repo:
        return findings

    adjusted: list[FindingItem] = []
    for f in findings:
        if f.rule_id in LIBRARY_NORMAL_RULES and not f.in_test_or_docs:
            new_sev = _DOWNGRADE_ONE[f.severity]
            note_part = "common in libraries, review manually"
            note = f"{f.note} ({note_part})" if f.note else note_part
            adjusted.append(f.model_copy(update={"severity": new_sev, "note": note}))
        else:
            adjusted.append(f)
    return adjusted


def calculate_score(
    findings: list[FindingItem],
    is_library_repo: bool = False,
) -> ScoreBreakdown:
    """Calculate split Security & Quality scores, grade, counts, and top reasons."""
    counts: dict[Severity, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    sec_raw_by_rule: dict[str, int] = {}
    qual_raw_by_rule: dict[str, int] = {}
    td_raw_by_rule: dict[str, int] = {}
    occ_by_rule: dict[str, int] = {}
    cat_by_rule: dict[str, str] = {}
    sev_by_rule: dict[str, str] = {}

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    has_high_or_critical_prod = False
    has_severe_critical_prod = False

    for finding in findings:
        counts[finding.severity] += 1
        rid = finding.rule_id
        occ_by_rule[rid] = occ_by_rule.get(rid, 0) + 1
        cat_by_rule.setdefault(rid, finding.category)
        if rid not in sev_by_rule or sev_rank[finding.severity] < sev_rank[sev_by_rule[rid]]:
            sev_by_rule[rid] = finding.severity

        weight = SEVERITY_PENALTY[finding.severity]

        if finding.in_test_or_docs:
            # Findings in tests, docs, examples, fixtures, benchmarks, scripts <= 25% penalty
            td_weight = math.ceil(weight * 0.25) if weight > 0 else 0
            td_raw_by_rule[rid] = td_raw_by_rule.get(rid, 0) + td_weight
            continue

        if finding.category == "bug/quality":
            qual_raw_by_rule[rid] = qual_raw_by_rule.get(rid, 0) + max(weight, 2) if weight else 0
            continue

        if finding.severity in {"high", "critical"}:
            has_high_or_critical_prod = True
        if finding.severity == "critical" and rid in SEVERE_CRITICAL_RULES:
            has_severe_critical_prod = True

        sec_raw_by_rule[rid] = sec_raw_by_rule.get(rid, 0) + weight

    deductions: list[ScoreDeduction] = []
    sec_penalty_total = 0
    qual_penalty_total = 0
    td_penalty_total = 0

    for rid in sorted(occ_by_rule.keys()):
        cat = cat_by_rule[rid]
        sev = sev_by_rule[rid]
        occ = occ_by_rule[rid]
        raw_sec = sec_raw_by_rule.get(rid, 0)
        raw_qual = qual_raw_by_rule.get(rid, 0)
        raw_td = td_raw_by_rule.get(rid, 0)

        if cat == "bug/quality":
            applied_q = min(MAX_PENALTY_PER_RULE, raw_qual)
            qual_penalty_total += applied_q
            if applied_q > 0 or raw_td > 0:
                deductions.append(
                    ScoreDeduction(
                        rule_id=rid,
                        category=cat,
                        severity=sev,
                        occurrences=occ,
                        raw_penalty=raw_qual + raw_td,
                        applied_penalty=applied_q,
                        capped=applied_q < (raw_qual + raw_td),
                    )
                )
            continue

        applied_sec = 0
        if raw_sec > 0:
            cap = MAX_PENALTY_PER_RULE
            if is_library_repo and rid in LIBRARY_NORMAL_RULES:
                cap = MAX_PENALTY_LIBRARY_NORMAL_RULE
            elif cat == "config" and sev in {"low", "medium"}:
                cap = MAX_PENALTY_CONFIG_HYGIENE_RULE
            applied_sec = min(cap, raw_sec)
            sec_penalty_total += applied_sec

        applied_td = 0
        if raw_td > 0:
            rem_td = max(0, MAX_PENALTY_TEST_OR_DOCS_TOTAL - td_penalty_total)
            applied_td = min(raw_td, rem_td)
            td_penalty_total += applied_td
            sec_penalty_total += applied_td

        total_applied = applied_sec + applied_td
        total_raw = raw_sec + raw_td
        if total_applied > 0 or total_raw > 0:
            deductions.append(
                ScoreDeduction(
                    rule_id=rid,
                    category=cat,
                    severity=sev,
                    occurrences=occ,
                    raw_penalty=total_raw,
                    applied_penalty=total_applied,
                    capped=total_applied < total_raw,
                )
            )

    security_score = max(0, 100 - sec_penalty_total)
    quality_score = max(0, 100 - qual_penalty_total)

    # Quality may lower the headline security score by at most 5 points
    quality_impact = min(MAX_QUALITY_IMPACT_ON_SECURITY, (100 - quality_score) // 10)
    if qual_penalty_total > 0 and quality_impact == 0:
        quality_impact = min(MAX_QUALITY_IMPACT_ON_SECURITY, 1)

    headline = max(0, security_score - quality_impact)

    # Repos with only low/medium findings cannot score below 60
    if not has_high_or_critical_prod and headline < 60:
        headline = 60

    # Real severe critical findings (leaked key, private key, committed .env, curl|sh)
    # force score below 60 and can drop it below 40.
    if has_severe_critical_prod:
        if headline > 39:
            headline = max(0, min(39, headline - 25))
        if security_score > 39:
            security_score = max(0, min(39, security_score - 25))

    deductions.sort(key=lambda d: (-d.applied_penalty, d.category, d.rule_id))

    top_reasons: list[str] = []
    for d in deductions:
        if d.applied_penalty <= 0:
            continue
        suffix = " (quality)" if d.category == "bug/quality" else ""
        top_reasons.append(f"{d.rule_id} ({d.occurrences}x, -{d.applied_penalty}){suffix}")
        if len(top_reasons) >= 3:
            break
    if not top_reasons:
        top_reasons.append("No significant security or quality penalties detected.")

    return ScoreBreakdown(
        score=headline,
        security_score=security_score,
        quality_score=quality_score,
        quality_impact=quality_impact,
        is_library_repo=is_library_repo,
        grade=grade_for_score(headline),  # type: ignore[arg-type]
        critical_count=counts["critical"],
        high_count=counts["high"],
        medium_count=counts["medium"],
        low_count=counts["low"],
        info_count=counts["info"],
        top_reasons=top_reasons,
        deductions=deductions,
    )
