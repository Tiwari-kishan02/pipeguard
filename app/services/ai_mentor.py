"""Optional AI explanation helper — strictly OFF unless ANTHROPIC_API_KEY is configured."""

import httpx

from app.config import get_settings

AI_LABEL = "AI suggestion, review before use"
_ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"


def is_ai_enabled() -> bool:
    """Return True only when the operator explicitly configured ANTHROPIC_API_KEY."""
    return bool(get_settings().ANTHROPIC_API_KEY.strip())


def explain_finding_with_ai(
    rule_title: str,
    description: str,
    masked_snippet: str = "",
    client: httpx.Client | None = None,
) -> dict[str, str] | None:
    """Request a short defensive explanation using ONLY masked snippet & rule text.

    Returns ``None`` immediately when AI is disabled or if the API call fails.
    Never applies fixes automatically.
    """
    api_key = get_settings().ANTHROPIC_API_KEY.strip()
    if not api_key:
        return None

    safe_snippet = (masked_snippet or "")[:200]
    prompt = (
        "You are a secure Python coding mentor. Explain in 3 short sentences why this "
        "issue matters and how to fix it safely. Do not suggest disabling security checks.\n"
        f"Rule: {rule_title}\n"
        f"Summary: {description[:400]}\n"
        f"Masked preview: {safe_snippet}"
    )

    owns_client = client is None
    http = client or httpx.Client(timeout=8.0)
    try:
        resp = http.post(
            _ANTHROPIC_URL,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": "claude-3-5-haiku-latest",
                "max_tokens": 220,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        if resp.status_code != 200:
            return None
        content = resp.json().get("content", [])
        text = next((b.get("text", "") for b in content if b.get("type") == "text"), "").strip()
        if not text:
            return None
        return {"label": AI_LABEL, "text": text}
    except httpx.HTTPError:
        return None
    finally:
        if owns_client:
            http.close()
