"""Opt-in SVG score badge endpoint (private by default)."""

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.repository import Repository
from app.models.scan import Scan

router = APIRouter(tags=["badge"])

_GRADE_COLORS = {
    "A": "#10b981",
    "B": "#22d3ee",
    "C": "#f59e0b",
    "D": "#f97316",
    "F": "#f43f5e",
}


def _render_badge_svg(label: str, value: str, color: str) -> str:
    label_w = max(72, len(label) * 7 + 16)
    value_w = max(68, len(value) * 7 + 16)
    total_w = label_w + value_w
    label_x = label_w / 2
    value_x = label_w + value_w / 2
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
        f'role="img" aria-label="{label}: {value}">'
        f'<rect width="{label_w}" height="20" rx="4" fill="#0b1222"/>'
        f'<rect x="{label_w}" width="{value_w}" height="20" rx="4" fill="{color}"/>'
        f'<rect x="{label_w}" width="4" height="20" fill="{color}"/>'
        '<g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,Geneva,sans-serif" font-size="11">'
        f'<text x="{label_x:.1f}" y="14" fill="#e2e8f0">{label}</text>'
        f'<text x="{value_x:.1f}" y="14" font-weight="bold" fill="#060b16">{value}</text>'
        f"</g></svg>"
    )


@router.get("/badge/{project_id}.svg")
def project_score_badge(project_id: int, db: Session = Depends(get_db)):
    """Serve an SVG security grade badge only when explicitly enabled by the owner."""
    repo = db.get(Repository, project_id)
    if repo is None or not bool(getattr(repo, "badge_enabled", False)):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Badge not enabled.")

    latest = db.scalar(
        select(Scan)
        .where(Scan.repository_id == repo.id, Scan.status == "completed")
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    if latest is None or latest.score is None:
        svg = _render_badge_svg("PipeGuard", "pending", "#64748b")
    else:
        grade = (latest.grade or "?").upper()
        color = _GRADE_COLORS.get(grade, "#64748b")
        svg = _render_badge_svg("PipeGuard", f"{grade} · {latest.score}", color)

    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache, max-age=300"},
    )
