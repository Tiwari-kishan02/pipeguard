"""Add secure coding mentor columns and lesson_progress table.

Revision ID: 0002_mentor_features
Revises: 0001_initial
Create Date: 2026-12-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_mentor_features"
down_revision: str | Sequence[str] | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add mentor fields across users, repositories, scans, findings, and lesson_progress."""
    op.add_column(
        "users",
        sa.Column("has_write_scope", sa.Boolean(), server_default=sa.false(), nullable=False),
    )

    op.add_column("repositories", sa.Column("detected_stack", sa.Text(), nullable=True))
    op.add_column(
        "repositories",
        sa.Column("issues_fixed_total", sa.Integer(), server_default="0", nullable=False),
    )

    op.add_column(
        "scans",
        sa.Column("info_count", sa.Integer(), server_default="0", nullable=False),
    )
    op.add_column("scans", sa.Column("detected_stack", sa.Text(), nullable=True))
    op.add_column("scans", sa.Column("scanner_versions", sa.Text(), nullable=True))
    op.add_column("scans", sa.Column("score_breakdown_json", sa.Text(), nullable=True))
    op.add_column(
        "scans",
        sa.Column("fixed_count", sa.Integer(), server_default="0", nullable=False),
    )
    op.add_column(
        "scans",
        sa.Column("new_count", sa.Integer(), server_default="0", nullable=False),
    )

    op.add_column(
        "findings",
        sa.Column("category", sa.String(length=32), server_default="security", nullable=False),
    )
    op.add_column("findings", sa.Column("cwe", sa.String(length=32), nullable=True))
    op.add_column("findings", sa.Column("owasp", sa.String(length=32), nullable=True))
    op.add_column("findings", sa.Column("code_snippet", sa.String(length=256), nullable=True))
    op.add_column(
        "findings",
        sa.Column("autofix_available", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column(
        "findings",
        sa.Column("in_test_or_docs", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column("findings", sa.Column("note", sa.Text(), nullable=True))
    op.add_column("findings", sa.Column("fingerprint", sa.String(length=64), nullable=True))

    op.create_index(op.f("ix_findings_category"), "findings", ["category"], unique=False)
    op.create_index(op.f("ix_findings_rule_id"), "findings", ["rule_id"], unique=False)
    op.create_index(op.f("ix_findings_fingerprint"), "findings", ["fingerprint"], unique=False)

    op.create_table(
        "lesson_progress",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "rule_id", name="uq_user_lesson_rule"),
    )
    op.create_index(
        op.f("ix_lesson_progress_user_id"), "lesson_progress", ["user_id"], unique=False
    )
    op.create_index(
        op.f("ix_lesson_progress_rule_id"), "lesson_progress", ["rule_id"], unique=False
    )


def downgrade() -> None:
    """Revert mentor feature additions."""
    op.drop_index(op.f("ix_lesson_progress_rule_id"), table_name="lesson_progress")
    op.drop_index(op.f("ix_lesson_progress_user_id"), table_name="lesson_progress")
    op.drop_table("lesson_progress")

    op.drop_index(op.f("ix_findings_fingerprint"), table_name="findings")
    op.drop_index(op.f("ix_findings_rule_id"), table_name="findings")
    op.drop_index(op.f("ix_findings_category"), table_name="findings")
    op.drop_column("findings", "fingerprint")
    op.drop_column("findings", "note")
    op.drop_column("findings", "in_test_or_docs")
    op.drop_column("findings", "autofix_available")
    op.drop_column("findings", "code_snippet")
    op.drop_column("findings", "owasp")
    op.drop_column("findings", "cwe")
    op.drop_column("findings", "category")

    op.drop_column("scans", "new_count")
    op.drop_column("scans", "fixed_count")
    op.drop_column("scans", "score_breakdown_json")
    op.drop_column("scans", "scanner_versions")
    op.drop_column("scans", "detected_stack")
    op.drop_column("scans", "info_count")

    op.drop_column("repositories", "issues_fixed_total")
    op.drop_column("repositories", "detected_stack")

    op.drop_column("users", "has_write_scope")
