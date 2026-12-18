"""Authentication dependencies using signed cookie sessions."""

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User


def get_current_user_optional(
    request: Request,
    db: Session = Depends(get_db),
) -> User | None:
    """Return the authenticated User from the signed session cookie, or None."""
    user_id = request.session.get("user_id")
    if not isinstance(user_id, int):
        return None
    return db.get(User, user_id)


def require_current_user(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
) -> User:
    """Require an authenticated user; redirect browser GETs or return 401 for API/POST."""
    if user is not None:
        return user

    is_htmx = request.headers.get("HX-Request") == "true"
    accepts_html = "text/html" in request.headers.get("accept", "")
    if request.method == "GET" and accepts_html and not is_htmx:
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": "/"},
        )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
    )
