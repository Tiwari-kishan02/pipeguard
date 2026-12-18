"""GitHub OAuth and REST API client helpers."""

import httpx
from authlib.integrations.starlette_client import OAuth

from app.config import get_settings

GITHUB_API_BASE = "https://api.github.com"


def get_github_oauth() -> OAuth:
    """Create configured Authlib OAuth registry for GitHub."""
    settings = get_settings()
    oauth = OAuth()
    oauth.register(
        name="github",
        client_id=settings.GITHUB_CLIENT_ID,
        client_secret=settings.GITHUB_CLIENT_SECRET,
        access_token_url="https://github.com/login/oauth/access_token",
        authorize_url="https://github.com/login/oauth/authorize",
        api_base_url=f"{GITHUB_API_BASE}/",
        client_kwargs={"scope": "read:user repo"},
    )
    return oauth


async def fetch_github_user(access_token: str) -> dict:
    """Fetch authenticated GitHub user profile."""
    settings = get_settings()
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "PipeGuard/1.0",
    }
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        resp = await client.get(f"{GITHUB_API_BASE}/user", headers=headers)
        resp.raise_for_status()
        return resp.json()


async def fetch_user_repositories(access_token: str) -> list[dict]:
    """List up to 100 repositories accessible to the authenticated GitHub user."""
    settings = get_settings()
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "PipeGuard/1.0",
    }
    params = {
        "sort": "updated",
        "per_page": 100,
        "affiliation": "owner,collaborator,organization_member",
    }
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        resp = await client.get(f"{GITHUB_API_BASE}/user/repos", headers=headers, params=params)
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, list) else []


def fetch_repo_metadata(
    full_name: str,
    access_token: str | None = None,
    client: httpx.Client | None = None,
) -> dict:
    """Fetch metadata for a specific GitHub repository synchronously."""
    settings = get_settings()
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "PipeGuard/1.0",
    }
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"

    owns_client = client is None
    http = client or httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS)
    try:
        resp = http.get(f"{GITHUB_API_BASE}/repos/{full_name}", headers=headers)
        resp.raise_for_status()
        return resp.json()
    finally:
        if owns_client:
            http.close()
