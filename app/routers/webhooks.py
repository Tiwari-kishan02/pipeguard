"""GitHub push webhook handler (constant-time signature verification + fast queuing)."""

import json

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models.repository import Repository
from app.models.scan import Scan
from app.services.crypto import verify_github_webhook_signature

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


@router.post("/github")
async def github_webhook(
    request: Request,
    x_github_event: str = Header(default=""),
    x_hub_signature_256: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Verify GitHub webhook signature and queue a scan on push events within 2 seconds."""
    settings = get_settings()
    if not settings.WEBHOOK_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Webhook secret is not configured.",
        )

    body = await request.body()
    if not verify_github_webhook_signature(body, x_hub_signature_256, settings.WEBHOOK_SECRET):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature.",
        )

    if x_github_event == "ping":
        return {"status": "pong"}

    if x_github_event != "push":
        return {"status": "ignored", "event": x_github_event}

    try:
        payload = json.loads(body)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload.",
        ) from exc

    repo_info = payload.get("repository") if isinstance(payload, dict) else None
    full_name = repo_info.get("full_name") if isinstance(repo_info, dict) else None
    if not isinstance(full_name, str) or not full_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing repository.full_name in webhook payload.",
        )

    commit_sha = payload.get("after") if isinstance(payload.get("after"), str) else None
    matching_repos = list(
        db.scalars(
            select(Repository).where(func.lower(Repository.full_name) == full_name.lower())
        ).all()
    )

    queued_ids: list[int] = []
    for repo in matching_repos:
        repo.webhook_enabled = True
        scan = Scan(
            repository_id=repo.id,
            status="queued",
            trigger="webhook",
            commit_sha=commit_sha,
        )
        db.add(scan)
        db.flush()
        queued_ids.append(scan.id)

    db.commit()
    return {"status": "queued", "queued_count": len(queued_ids), "scan_ids": queued_ids}
