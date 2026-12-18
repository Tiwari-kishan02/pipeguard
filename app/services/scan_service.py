"""Scan orchestration and persistence service."""

from datetime import UTC, datetime

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.repository import Repository
from app.models.scan import Scan
from app.scanners.runner import run_repository_scan
from app.scanners.zip_fetcher import ScanError
from app.schemas.scan import parse_github_repo_input
from app.services.crypto import decrypt_token


def _utcnow() -> datetime:
    return datetime.now(UTC)


def execute_repo_scan(
    db: Session,
    repo: Repository,
    scan: Scan,
    github_client: httpx.Client | None = None,
    osv_client: httpx.Client | None = None,
) -> Scan:
    """Run a repository scan synchronously and persist findings, score, and status."""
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

    # Replace findings if retrying a scan row
    scan.findings.clear()
    for item in result.findings:
        scan.findings.append(
            Finding(
                scanner_type=item.scanner_type,
                rule_id=item.rule_id,
                severity=item.severity,
                file_path=item.file_path,
                line_number=item.line_number,
                masked_preview=item.masked_preview,
                description=item.description,
                fix_suggestion=item.fix_suggestion,
            )
        )

    scan.files_scanned = result.files_scanned
    scan.score = result.breakdown.score
    scan.grade = result.breakdown.grade
    scan.critical_count = result.breakdown.critical_count
    scan.high_count = result.breakdown.high_count
    scan.medium_count = result.breakdown.medium_count
    scan.low_count = result.breakdown.low_count
    scan.status = "completed"
    scan.completed_at = _utcnow()
    db.commit()
    db.refresh(scan)
    return scan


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

    for item in result.findings:
        scan.findings.append(
            Finding(
                scanner_type=item.scanner_type,
                rule_id=item.rule_id,
                severity=item.severity,
                file_path=item.file_path,
                line_number=item.line_number,
                masked_preview=item.masked_preview,
                description=item.description,
                fix_suggestion=item.fix_suggestion,
            )
        )

    scan.files_scanned = result.files_scanned
    scan.score = result.breakdown.score
    scan.grade = result.breakdown.grade
    scan.critical_count = result.breakdown.critical_count
    scan.high_count = result.breakdown.high_count
    scan.medium_count = result.breakdown.medium_count
    scan.low_count = result.breakdown.low_count
    scan.status = "completed"
    scan.completed_at = _utcnow()
    db.commit()
    db.refresh(scan)
    return scan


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
