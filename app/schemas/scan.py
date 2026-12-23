"""Pydantic v2 schemas for scans, findings, scoring, and URL validation."""

import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
ScannerType = Literal[
    "secret",
    "dependency",
    "dockerfile",
    "python_security",
    "python_quality",
    "config",
    "frontend",
]
Category = Literal["security", "dependency", "config", "bug/quality"]

_OWNER_REPO_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}$"
)


def parse_github_repo_input(raw: str) -> str:
    """Strictly validate and normalize a GitHub repository URL or owner/repo string.

    Accepts:
      - https://github.com/owner/repo
      - https://github.com/owner/repo.git
      - owner/repo
    Rejects non-github.com hosts, credentials in URLs, query strings, and invalid paths.
    """
    value = raw.strip()
    if not value:
        raise ValueError("Repository URL or owner/repo is required.")

    if "://" in value:
        parsed = urlparse(value)
        if parsed.scheme != "https":
            raise ValueError("Only https://github.com URLs are allowed.")
        if parsed.netloc.lower() != "github.com":
            raise ValueError("Only github.com repositories are supported.")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Invalid GitHub repository URL format.")
        path = parsed.path.strip("/")
        if path.endswith(".git"):
            path = path[:-4]
        parts = [p for p in path.split("/") if p]
        if len(parts) != 2:
            raise ValueError("URL must point to https://github.com/<owner>/<repo>.")
        candidate = f"{parts[0]}/{parts[1]}"
    else:
        candidate = value[:-4] if value.endswith(".git") else value

    if ".." in candidate or not _OWNER_REPO_RE.match(candidate):
        raise ValueError("Invalid repository name. Expected format: owner/repo.")

    return candidate


class GitHubRepoValidator(BaseModel):
    """Input validator for public GitHub repo submissions."""

    repo_url: str = Field(..., min_length=3, max_length=300)

    @field_validator("repo_url")
    @classmethod
    def validate_repo_url(cls, v: str) -> str:
        """Normalize and strictly validate the GitHub repository reference."""
        return parse_github_repo_input(v)


class FindingItem(BaseModel):
    """Single normalized finding produced by any PipeGuard scanner."""

    model_config = ConfigDict(from_attributes=True)

    scanner_type: ScannerType
    rule_id: str
    severity: Severity
    category: Category = "security"
    cwe: str | None = None
    owasp: str | None = None
    file_path: str
    line_number: int | None = None
    masked_preview: str | None = None
    code_snippet: str | None = None
    autofix_available: bool = False
    in_test_or_docs: bool = False
    note: str | None = None
    fingerprint: str | None = None
    description: str
    fix_suggestion: str


class ScoreDeduction(BaseModel):
    """Transparent per-rule score deduction entry."""

    rule_id: str
    category: str
    severity: str
    occurrences: int
    raw_penalty: int
    applied_penalty: int
    capped: bool = False


class ScoreBreakdown(BaseModel):
    """Computed security & quality scores, grade, severity counts, and deduction trace."""

    score: int = Field(..., ge=0, le=100)
    security_score: int = Field(100, ge=0, le=100)
    quality_score: int = Field(100, ge=0, le=100)
    quality_impact: int = Field(0, ge=0, le=5)
    is_library_repo: bool = False
    grade: Literal["A", "B", "C", "D", "F"]
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    top_reasons: list[str] = Field(default_factory=list)
    deductions: list[ScoreDeduction] = Field(default_factory=list)


class ScanSummary(BaseModel):
    """Summary metadata for a completed or queued scan."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    repo_name: str
    status: str
    trigger: str
    commit_sha: str | None = None
    score: int | None = None
    grade: str | None = None
    files_scanned: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    error_message: str | None = None
    created_at: datetime
    completed_at: datetime | None = None


class ScanExport(BaseModel):
    """JSON export schema for a scan report."""

    scan: ScanSummary
    findings: list[FindingItem]
