"""Add opt-in repository badge_enabled and per-finding user_status columns.

Revision ID: 0003_batch3_status_and_badge
Revises: 0002_mentor_features
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_batch3_status_and_badge"
down_revision: str | Sequence[str] | None = "0002_mentor_features"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add badge_enabled on repositories and user_status on findings."""
    op.add_column(
        "repositories",
        sa.Column("badge_enabled", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.add_column(
        "findings",
        sa.Column("user_status", sa.String(length=16), server_default="open", nullable=False),
    )
    op.create_index(op.f("ix_findings_user_status"), "findings", ["user_status"], unique=False)


def downgrade() -> None:
    """Revert badge_enabled and user_status columns."""
    op.drop_index(op.f("ix_findings_user_status"), table_name="findings")
    op.drop_column("findings", "user_status")
    op.drop_column("repositories", "badge_enabled")
