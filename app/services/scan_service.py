"""Scan orchestration, before/after diffing, and persistence service."""

import json
from datetime import UTC, datetime

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.repository import Repository
from app.models.scan import Scan
from app.scanners.runner import ScanExecutionResult, run_repository_scan
from app.scanners.zip_fetcher import ScanError
from app.schemas.scan import parse_github_repo_input
from app.services.crypto import decrypt_token


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _persist_result(
    db: Session,
    scan: Scan,
    result: ScanExecutionResult,
    previous_scan: Scan | None = None,
    repo: Repository | None = None,
) -> Scan:
    """Persist scan findings, metadata, transparent breakdown, and before/after deltas."""
    scan.findings.clear()
    new_fps: set[str] = set()
    for item in result.findings:
        if item.fingerprint:
            new_fps.add(item.fingerprint)
        scan.findings.append(
            Finding(
                scanner_type=item.scanner_type,
                rule_id=item.rule_id,
                severity=item.severity,
                category=item.category,
                cwe=item.cwe,
                owasp=item.owasp,
                file_path=item.file_path,
                line_number=item.line_number,
                masked_preview=item.masked_preview,
                code_snippet=item.code_snippet,
                autofix_available=item.autofix_available,
                in_test_or_docs=item.in_test_or_docs,
                note=item.note,
                fingerprint=item.fingerprint,
                description=item.description,
                fix_suggestion=item.fix_suggestion,
            )
        )

    fixed_count = 0
    new_count = 0
    if previous_scan is not None:
        prev_fps = {f.fingerprint for f in previous_scan.findings if f.fingerprint}
        fixed_count = len(prev_fps - new_fps)
        new_count = len(new_fps - prev_fps)

    scan.files_scanned = result.files_scanned
    scan.score = result.breakdown.score
    scan.grade = result.breakdown.grade
    scan.critical_count = result.breakdown.critical_count
    scan.high_count = result.breakdown.high_count
    scan.medium_count = result.breakdown.medium_count
    scan.low_count = result.breakdown.low_count
    scan.info_count = result.breakdown.info_count
    scan.detected_stack = json.dumps(result.detected_stack)
    scan.scanner_versions = json.dumps(result.scanner_versions)
    scan.score_breakdown_json = json.dumps(
        {
            "security_score": result.breakdown.security_score,
            "quality_score": result.breakdown.quality_score,
            "quality_impact": result.breakdown.quality_impact,
            "is_library_repo": result.breakdown.is_library_repo,
            "top_reasons": result.breakdown.top_reasons,
            "deductions": [d.model_dump() for d in result.breakdown.deductions],
        }
    )
    scan.fixed_count = fixed_count
    scan.new_count = new_count
    scan.status = "completed"
    scan.completed_at = _utcnow()

    if repo is not None:
        repo.detected_stack = json.dumps(result.detected_stack)
        if fixed_count > 0:
            repo.issues_fixed_total = (repo.issues_fixed_total or 0) + fixed_count

    db.commit()
    db.refresh(scan)
    return scan


def execute_repo_scan(
    db: Session,
    repo: Repository,
    scan: Scan,
    github_client: httpx.Client | None = None,
    osv_client: httpx.Client | None = None,
) -> Scan:
    """Run a repository scan synchronously and persist findings, score, and deltas."""
    previous_scan = db.scalar(
        select(Scan)
        .where(
            Scan.repository_id == repo.id,
            Scan.status == "completed",
            Scan.id != scan.id,
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )

    scan.status = "running"
    scan.error_message = None
    db.commit()

    token: str | None = None
    if repo.user and repo.user.encrypted_token:
        try:
            token = decrypt_token(repo.user.encrypted_token)
        except ValueError:
            token = None

    try:
        result = run_repository_scan(
            repo_full_name=repo.full_name,
            ref=scan.commit_sha or repo.default_branch,
            token=token,
            github_client=github_client,
            osv_client=osv_client,
        )
    except ScanError as exc:
        scan.status = "failed"
        scan.error_message = str(exc)
        scan.completed_at = _utcnow()
        db.commit()
        db.refresh(scan)
        return scan
    except Exception:
        scan.status = "failed"
        scan.error_message = "Unexpected error while scanning repository."
        scan.completed_at = _utcnow()
        db.commit()
        db.refresh(scan)
        return scan

    return _persist_result(db, scan, result, previous_scan=previous_scan, repo=repo)


def execute_demo_scan(
    db: Session,
    repo_url: str,
    github_client: httpx.Client | None = None,
    osv_client: httpx.Client | None = None,
) -> Scan:
    """Execute an unauthenticated public repository scan for the /demo page."""
    full_name = parse_github_repo_input(repo_url)
    scan = Scan(
        repository_id=None,
        demo_repo_name=full_name,
        status="running",
        trigger="demo",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    try:
        result = run_repository_scan(
            repo_full_name=full_name,
            ref=None,
            token=None,
            github_client=github_client,
            osv_client=osv_client,
        )
    except ScanError as exc:
        scan.status = "failed"
        scan.error_message = str(exc)
        scan.completed_at = _utcnow()
        db.commit()
        db.refresh(scan)
        return scan
    except Exception:
        scan.status = "failed"
        scan.error_message = "Unexpected error while scanning public repository."
        scan.completed_at = _utcnow()
        db.commit()
        db.refresh(scan)
        return scan

    return _persist_result(db, scan, result)


def process_queued_scans(
    db: Session,
    max_scans: int = 3,
    repo_id: int | None = None,
    github_client: httpx.Client | None = None,
    osv_client: httpx.Client | None = None,
) -> list[Scan]:
    """Synchronously execute up to ``max_scans`` queued scans."""
    stmt = (
        select(Scan)
        .where(Scan.status == "queued", Scan.repository_id.is_not(None))
        .order_by(Scan.created_at.asc())
        .limit(max_scans)
    )
    if repo_id is not None:
        stmt = stmt.where(Scan.repository_id == repo_id)

    queued = list(db.scalars(stmt).all())
    processed: list[Scan] = []
    for scan in queued:
        if scan.repository is None:
            continue
        processed.append(
            execute_repo_scan(
                db=db,
                repo=scan.repository,
                scan=scan,
                github_client=github_client,
                osv_client=osv_client,
            )
        )
    return processed
