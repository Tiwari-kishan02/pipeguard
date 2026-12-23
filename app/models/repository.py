"""Repository ORM model."""

from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(UTC)


class Repository(Base):
    """Connected GitHub repository owned by a user."""

    __tablename__ = "repositories"
    __table_args__ = (UniqueConstraint("user_id", "full_name", name="uq_user_repo_full_name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    github_repo_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    full_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    default_branch: Mapped[str] = mapped_column(String(128), default="main", nullable=False)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    webhook_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    badge_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    detected_stack: Mapped[str | None] = mapped_column(Text, nullable=True)
    issues_fixed_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    user = relationship("User", back_populates="repositories")
    scans = relationship(
        "Scan",
        back_populates="repository",
        cascade="all, delete-orphan",
        order_by="desc(Scan.created_at)",
    )
