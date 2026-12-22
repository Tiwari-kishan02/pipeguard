"""GitHub OAuth and REST API client helpers."""

import httpx
from authlib.integrations.starlette_client import OAuth

from app.config import get_settings

GITHUB_API_BASE = "https://api.github.com"


def get_github_oauth(scope: str = "read:user") -> OAuth:
    """Create configured Authlib OAuth registry for GitHub with minimum requested scope."""
    settings = get_settings()
    oauth = OAuth()
    oauth.register(
        name="github",
        client_id=settings.GITHUB_CLIENT_ID,
        client_secret=settings.GITHUB_CLIENT_SECRET,
        access_token_url="https://github.com/login/oauth/access_token",
        authorize_url="https://github.com/login/oauth/authorize",
        api_base_url=f"{GITHUB_API_BASE}/",
        client_kwargs={"scope": scope},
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


def create_autofix_pull_request(
    full_name: str,
    base_branch: str,
    new_branch: str,
    files: dict[str, str],
    commit_message: str,
    pr_title: str,
    pr_body: str,
    access_token: str,
    client: httpx.Client | None = None,
) -> dict:
    """Create a new branch (never touching default branch), commit safe fixes, and open a PR."""
    settings = get_settings()
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "PipeGuard/2.0",
    }
    owns_client = client is None
    http = client or httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS)
    try:
        # 1. Read HEAD commit SHA of the default branch
        ref_resp = http.get(
            f"{GITHUB_API_BASE}/repos/{full_name}/git/ref/heads/{base_branch}",
            headers=headers,
        )
        ref_resp.raise_for_status()
        base_commit_sha = ref_resp.json()["object"]["sha"]

        # 2. Read base tree SHA
        commit_resp = http.get(
            f"{GITHUB_API_BASE}/repos/{full_name}/git/commits/{base_commit_sha}",
            headers=headers,
        )
        commit_resp.raise_for_status()
        base_tree_sha = commit_resp.json()["tree"]["sha"]

        # 3. Create blobs and tree for changed files only
        tree_entries = []
        for path, content in files.items():
            blob_resp = http.post(
                f"{GITHUB_API_BASE}/repos/{full_name}/git/blobs",
                headers=headers,
                json={"content": content, "encoding": "utf-8"},
            )
            blob_resp.raise_for_status()
            tree_entries.append(
                {
                    "path": path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": blob_resp.json()["sha"],
                }
            )

        tree_resp = http.post(
            f"{GITHUB_API_BASE}/repos/{full_name}/git/trees",
            headers=headers,
            json={"base_tree": base_tree_sha, "tree": tree_entries},
        )
        tree_resp.raise_for_status()
        new_tree_sha = tree_resp.json()["sha"]

        # 4. Create commit on top of base commit
        new_commit_resp = http.post(
            f"{GITHUB_API_BASE}/repos/{full_name}/git/commits",
            headers=headers,
            json={
                "message": commit_message,
                "tree": new_tree_sha,
                "parents": [base_commit_sha],
            },
        )
        new_commit_resp.raise_for_status()
        new_commit_sha = new_commit_resp.json()["sha"]

        # 5. Create brand-new branch pipeguard/fixes-<timestamp>
        create_ref_resp = http.post(
            f"{GITHUB_API_BASE}/repos/{full_name}/git/refs",
            headers=headers,
            json={"ref": f"refs/heads/{new_branch}", "sha": new_commit_sha},
        )
        create_ref_resp.raise_for_status()

        # 6. Open Pull Request against default branch
        pr_resp = http.post(
            f"{GITHUB_API_BASE}/repos/{full_name}/pulls",
            headers=headers,
            json={
                "title": pr_title,
                "head": new_branch,
                "base": base_branch,
                "body": pr_body,
            },
        )
        pr_resp.raise_for_status()
        return pr_resp.json()
    finally:
        if owns_client:
            http.close()
