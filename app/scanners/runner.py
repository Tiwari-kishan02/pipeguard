"""Orchestrates repository download, all three scanners, scoring, and cleanup."""

from dataclasses import dataclass
from pathlib import Path

import httpx

from app.scanners.dependencies import (
    PackageDependency,
    is_dependency_manifest,
    parse_dependencies,
    scan_dependencies_with_osv,
)
from app.scanners.dockerfile import is_dockerfile, scan_dockerfile
from app.scanners.secrets import scan_text_for_secrets
from app.scanners.zip_fetcher import fetch_and_extract_repo
from app.schemas.scan import FindingItem, ScoreBreakdown
from app.services.scoring import calculate_score

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class ScanExecutionResult:
    """Complete in-memory output of a repository scan."""

    files_scanned: int
    findings: list[FindingItem]
    breakdown: ScoreBreakdown


def scan_extracted_files(
    files: list[tuple[str, Path]],
    osv_client: httpx.Client | None = None,
) -> ScanExecutionResult:
    """Run secret, Dockerfile, and dependency scanners over extracted repository files."""
    findings: list[FindingItem] = []
    dependencies: list[PackageDependency] = []

    for rel_path, disk_path in files:
        try:
            content = disk_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        findings.extend(scan_text_for_secrets(rel_path, content))

        if is_dockerfile(rel_path):
            findings.extend(scan_dockerfile(rel_path, content))

        if is_dependency_manifest(rel_path):
            dependencies.extend(parse_dependencies(rel_path, content))

    if dependencies:
        findings.extend(scan_dependencies_with_osv(dependencies, client=osv_client))

    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            f.file_path,
            f.line_number or 0,
        )
    )
    breakdown = calculate_score(findings)

    return ScanExecutionResult(
        files_scanned=len(files),
        findings=findings,
        breakdown=breakdown,
    )


def run_repository_scan(
    repo_full_name: str,
    ref: str | None = None,
    token: str | None = None,
    github_client: httpx.Client | None = None,
    osv_client: httpx.Client | None = None,
) -> ScanExecutionResult:
    """Fetch repository archive into /tmp, scan all engines, score, and clean up."""
    with fetch_and_extract_repo(
        repo_full_name=repo_full_name,
        ref=ref,
        token=token,
        client=github_client,
    ) as files:
        return scan_extracted_files(files, osv_client=osv_client)
