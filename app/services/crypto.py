"""Cryptographic utilities: Fernet token encryption, CSRF tokens, and HMAC verification."""

import base64
import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request, status

from app.config import get_settings


def _get_fernet() -> Fernet:
    """Return a configured Fernet instance using FERNET_KEY from environment."""
    settings = get_settings()
    raw_key = settings.FERNET_KEY.strip()
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except Exception as exc:
            raise RuntimeError("FERNET_KEY is not a valid 32-byte URL-safe base64 key.") from exc

    if settings.is_production:
        raise RuntimeError("FERNET_KEY must be configured in production.")

    # Deterministic fallback only for local dev when FERNET_KEY is unset
    derived = base64.urlsafe_b64encode(hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest())
    return Fernet(derived)


def encrypt_token(plain_token: str) -> str:
    """Encrypt a GitHub OAuth access token before storing it in the database."""
    return _get_fernet().encrypt(plain_token.encode("utf-8")).decode("utf-8")


def decrypt_token(cipher_text: str) -> str:
    """Decrypt a stored GitHub OAuth access token."""
    try:
        return _get_fernet().decrypt(cipher_text.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Unable to decrypt stored access token.") from exc


def get_or_create_csrf_token(request: Request) -> str:
    """Return the session-bound CSRF token, generating one if absent."""
    token = request.session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 16:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def verify_csrf_token(expected: str | None, provided: str | None) -> bool:
    """Constant-time validation of a CSRF token."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


async def require_csrf(request: Request) -> None:
    """FastAPI dependency enforcing CSRF tokens on state-changing routes."""
    expected = request.session.get("csrf_token")
    provided = request.headers.get("X-CSRF-Token")
    if not provided:
        content_type = request.headers.get("content-type", "")
        is_form = (
            "application/x-www-form-urlencoded" in content_type
            or "multipart/form-data" in content_type
        )
        if is_form:
            form = await request.form()
            raw_val = form.get("csrf_token")
            provided = raw_val if isinstance(raw_val, str) else None

    if not verify_csrf_token(expected if isinstance(expected, str) else None, provided):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )


def verify_github_webhook_signature(
    payload: bytes,
    signature_header: str | None,
    secret: str,
) -> bool:
    """Verify GitHub X-Hub-Signature-256 header using constant-time comparison."""
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    return hmac.compare_digest(expected, signature_header)


def verify_bearer_secret(auth_header: str | None, expected_secret: str) -> bool:
    """Constant-time verification of Authorization: Bearer <secret>."""
    if not expected_secret or not auth_header:
        return False
    prefix = "Bearer "
    if not auth_header.startswith(prefix):
        return False
    token = auth_header[len(prefix) :].strip()
    return hmac.compare_digest(token, expected_secret)
