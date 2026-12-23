"""Orchestrates repository download, all static scanners, stack detection, scoring, and cleanup."""

from dataclasses import dataclass, field
from pathlib import Path

import httpx

from app.scanners.config_hygiene import scan_config_and_hygiene
from app.scanners.dependencies import (
    PackageDependency,
    is_dependency_manifest,
    parse_dependencies,
    scan_dependencies_with_osv,
)
from app.scanners.dockerfile import is_dockerfile, scan_dockerfile
from app.scanners.frontend import scan_frontend_file
from app.scanners.python_quality import scan_python_quality
from app.scanners.python_security import scan_python_security
from app.scanners.secrets import scan_text_for_secrets
from app.scanners.zip_fetcher import fetch_and_extract_repo
from app.schemas.scan import FindingItem, ScoreBreakdown
from app.services.scoring import apply_library_downgrades, calculate_score
from app.services.stack_detector import detect_stack, is_library_repo

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SCANNER_VERSIONS: dict[str, str] = {
    "secrets": "2.0.0",
    "dependencies": "2.0.0",
    "dockerfile": "2.0.0",
    "python_security": "1.0.0",
    "python_quality": "1.0.0",
    "config_hygiene": "1.0.0",
    "frontend": "1.0.0",
}


@dataclass
class ScanExecutionResult:
    """Complete in-memory output of a repository scan."""

    files_scanned: int
    findings: list[FindingItem]
    breakdown: ScoreBreakdown
    detected_stack: list[str] = field(default_factory=list)
    scanner_versions: dict[str, str] = field(default_factory=lambda: dict(SCANNER_VERSIONS))
    warnings: list[str] = field(default_factory=list)


def scan_extracted_files(
    files: list[tuple[str, Path]],
    osv_client: httpx.Client | None = None,
    initial_warnings: list[str] | None = None,
) -> ScanExecutionResult:
    """Run all pure-Python static scanners over extracted repository files."""
    findings: list[FindingItem] = []
    dependencies: list[PackageDependency] = []
    loaded_files: list[tuple[str, str]] = []
    warnings: list[str] = list(initial_warnings or [])

    for rel_path, disk_path in files:
        try:
            content = disk_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        loaded_files.append((rel_path, content))

        findings.extend(scan_text_for_secrets(rel_path, content))

        if rel_path.lower().endswith(".py"):
            findings.extend(scan_python_security(rel_path, content))
            findings.extend(scan_python_quality(rel_path, content))

        if is_dockerfile(rel_path):
            findings.extend(scan_dockerfile(rel_path, content))

        findings.extend(scan_frontend_file(rel_path, content))

        if is_dependency_manifest(rel_path):
            dependencies.extend(parse_dependencies(rel_path, content))

    findings.extend(scan_config_and_hygiene(loaded_files))

    if dependencies:
        findings.extend(
            scan_dependencies_with_osv(dependencies, client=osv_client, warnings_out=warnings)
        )

    detected_stack = detect_stack(loaded_files)
    lib_repo = is_library_repo(loaded_files)
    findings = apply_library_downgrades(findings, lib_repo)

    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            f.category,
            f.file_path,
            f.line_number or 0,
        )
    )
    breakdown = calculate_score(findings, is_library_repo=lib_repo)

    return ScanExecutionResult(
        files_scanned=len(files),
        findings=findings,
        breakdown=breakdown,
        detected_stack=detected_stack,
        scanner_versions=dict(SCANNER_VERSIONS),
        warnings=warnings,
    )


def run_repository_scan(
    repo_full_name: str,
    ref: str | None = None,
    token: str | None = None,
    github_client: httpx.Client | None = None,
    osv_client: httpx.Client | None = None,
) -> ScanExecutionResult:
    """Fetch repository archive into /tmp, scan all engines, score, and clean up."""
    warnings: list[str] = []
    with fetch_and_extract_repo(
        repo_full_name=repo_full_name,
        ref=ref,
        token=token,
        client=github_client,
        warnings_out=warnings,
    ) as files:
        return scan_extracted_files(files, osv_client=osv_client, initial_warnings=warnings)
