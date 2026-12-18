"""Tests for SQLAlchemy models and constraints."""

import pytest
from sqlalchemy.exc import IntegrityError

from app.models import Finding, Repository, Scan, User


def test_user_repo_scan_finding_relationships(db_session):
    """Verify relational creation and cascade relationships across core models."""
    user = User(github_id=12345, username="octocat", encrypted_token="enc-tok")
    db_session.add(user)
    db_session.flush()

    repo = Repository(
        user_id=user.id,
        github_repo_id=999,
        full_name="octocat/hello-world",
        default_branch="main",
        is_private=False,
    )
    db_session.add(repo)
    db_session.flush()

    scan = Scan(
        repository_id=repo.id,
        status="completed",
        trigger="manual",
        score=80,
        grade="B",
        files_scanned=12,
        critical_count=1,
    )
    db_session.add(scan)
    db_session.flush()

    finding = Finding(
        scan_id=scan.id,
        scanner_type="secret",
        rule_id="aws-access-key",
        severity="critical",
        file_path="config.py",
        line_number=4,
        masked_preview="AKIA****",
        description="AWS Access Key ID detected",
        fix_suggestion="Rotate key and use IAM roles or env vars.",
    )
    db_session.add(finding)
    db_session.commit()

    db_session.refresh(repo)
    assert len(repo.scans) == 1
    assert repo.scans[0].findings[0].masked_preview == "AKIA****"


def test_duplicate_repo_per_user_rejected(db_session):
    """A user cannot connect the same full_name repository twice."""
    user = User(github_id=42, username="dev")
    db_session.add(user)
    db_session.flush()

    db_session.add(Repository(user_id=user.id, full_name="dev/app"))
    db_session.commit()

    db_session.add(Repository(user_id=user.id, full_name="dev/app"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()
