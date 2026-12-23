"""GitHub OAuth and REST API client helpers."""

import httpx
from authlib.integrations.starlette_client import OAuth

from app.config import get_settings

GITHUB_API_BASE = "https://api.github.com"


class GitHubPRError(Exception):
    """Structured error raised when opening an auto-fix Pull Request fails."""

    def __init__(self, code: str, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _map_pr_http_error(exc: httpx.HTTPStatusError) -> GitHubPRError:
    code = exc.response.status_code
    body_text = ""
    try:
        payload = exc.response.json()
        body_text = str(payload.get("message", ""))
    except Exception:
        body_text = exc.response.text[:200]
    lower = body_text.lower()
    rl_remaining = exc.response.headers.get("x-ratelimit-remaining", "")

    if code == 401:
        return GitHubPRError(
            "expired_token",
            "Your GitHub token has expired or been revoked. Please sign out and log in again.",
            status_code=401,
        )
    if code == 429 or (code == 403 and (rl_remaining == "0" or "rate limit" in lower)):
        return GitHubPRError(
            "rate_limited",
            (
                "GitHub API rate limit reached. Please wait a few minutes and try again, "
                "or download the .diff file below."
            ),
            status_code=429,
        )
    if code in {403, 404}:
        return GitHubPRError(
            "no_write_access",
            (
                "You do not have write permission to open a PR on this repository "
                "(or the token lacks write scope). You can download the .diff patch "
                "and apply it locally instead."
            ),
            status_code=403,
        )
    if code == 409:
        return GitHubPRError(
            "conflict",
            (
                "The repository changed upstream while preparing the fix. "
                "Re-analyse the repository and try creating the PR again."
            ),
            status_code=409,
        )
    if code == 422 and ("already exists" in lower or "reference already exists" in lower):
        return GitHubPRError(
            "branch_exists",
            (
                "The fix branch already exists on GitHub. Wait a second and retry "
                "so a fresh timestamped branch is created."
            ),
            status_code=409,
        )
    return GitHubPRError(
        "github_error",
        (
            "GitHub rejected the Pull Request request. "
            "Please try again or download the .diff patch below."
        ),
        status_code=502,
    )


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
    except httpx.HTTPStatusError as exc:
        raise _map_pr_http_error(exc) from exc
    except httpx.HTTPError as exc:
        raise GitHubPRError(
            "network_error",
            (
                "Could not reach GitHub while creating the Pull Request. "
                "Please try again or download the .diff patch below."
            ),
            status_code=502,
        ) from exc
    finally:
        if owns_client:
            http.close()
