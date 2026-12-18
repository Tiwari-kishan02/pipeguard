"""Vercel Cron endpoint to process queued webhook scans."""

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.services.crypto import verify_bearer_secret
from app.services.scan_service import process_queued_scans

router = APIRouter(prefix="/api/cron", tags=["cron"])


@router.get("/run-queued")
def run_queued_cron(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Process queued scans when triggered by Vercel Cron with CRON_SECRET."""
    settings = get_settings()
    if not settings.CRON_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CRON_SECRET is not configured.",
        )

    if not verify_bearer_secret(authorization, settings.CRON_SECRET):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized cron request.",
        )

    processed = process_queued_scans(db=db, max_scans=3)
    return {
        "processed": len(processed),
        "scans": [
            {"id": s.id, "status": s.status, "score": s.score, "grade": s.grade} for s in processed
        ],
    }
