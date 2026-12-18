"""Database-backed per-IP hourly rate limiter using SHA-256 hashed IPs."""

import hashlib
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.rate_limit import RateLimit


def hash_ip(ip_address: str) -> str:
    """Hash a client IP address with SHA-256 so raw IPs are never persisted."""
    return hashlib.sha256(ip_address.strip().encode("utf-8")).hexdigest()


def get_client_ip(request: Request) -> str:
    """Extract client IP, respecting X-Forwarded-For from Vercel's proxy."""
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        first_ip = forwarded_for.split(",", 1)[0].strip()
        if first_ip:
            return first_ip
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes (e.g. from SQLite) to UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def get_remaining_quota(
    db: Session,
    ip_address: str,
    limit: int | None = None,
    window_seconds: int | None = None,
) -> int:
    """Return remaining public demo scans allowed for this IP in the current window."""
    settings = get_settings()
    max_count = limit if limit is not None else settings.DEMO_RATE_LIMIT_COUNT
    window = (
        window_seconds if window_seconds is not None else settings.DEMO_RATE_LIMIT_WINDOW_SECONDS
    )

    ip_digest = hash_ip(ip_address)
    row = db.scalar(select(RateLimit).where(RateLimit.ip_hash == ip_digest))
    if row is None:
        return max_count

    now = datetime.now(UTC)
    elapsed = (now - _ensure_utc(row.window_start)).total_seconds()
    if elapsed >= window:
        return max_count
    return max(0, max_count - row.count)


def check_and_increment_rate_limit(
    db: Session,
    ip_address: str,
    limit: int | None = None,
    window_seconds: int | None = None,
) -> tuple[bool, int]:
    """Check and consume 1 request from the IP's hourly quota.

    Returns ``(allowed, remaining_count)``.
    """
    settings = get_settings()
    max_count = limit if limit is not None else settings.DEMO_RATE_LIMIT_COUNT
    window = (
        window_seconds if window_seconds is not None else settings.DEMO_RATE_LIMIT_WINDOW_SECONDS
    )

    ip_digest = hash_ip(ip_address)
    now = datetime.now(UTC)
    row = db.scalar(select(RateLimit).where(RateLimit.ip_hash == ip_digest))

    if row is None:
        row = RateLimit(ip_hash=ip_digest, window_start=now, count=1)
        db.add(row)
        db.commit()
        return True, max(0, max_count - 1)

    elapsed = (now - _ensure_utc(row.window_start)).total_seconds()
    if elapsed >= window:
        row.window_start = now
        row.count = 1
        db.commit()
        return True, max(0, max_count - 1)

    if row.count >= max_count:
        return False, 0

    row.count += 1
    db.commit()
    return True, max(0, max_count - row.count)
