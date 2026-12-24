"""Public marketing, architecture, trust/legal, and SEO routes."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from app.config import get_settings
from app.models.user import User
from app.rules.catalog import RULES_CATALOG
from app.services.auth import get_current_user_optional
from app.services.crypto import get_or_create_csrf_token
from app.templating import templates

router = APIRouter(tags=["pages"])


@router.get("/", response_class=HTMLResponse)
def landing_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Render PipeGuard landing page."""
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "landing.html",
        {"user": user, "csrf_token": csrf_token},
    )


@router.get("/how-it-works", response_class=HTMLResponse)
def how_it_works_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Render architecture and security design explanation page with Mermaid diagram."""
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "how_it_works.html",
        {"user": user, "csrf_token": csrf_token},
    )


@router.get("/privacy", response_class=HTMLResponse)
def privacy_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Explain what data PipeGuard stores, never stores, encrypts, and how to delete it."""
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "privacy.html",
        {"user": user, "csrf_token": csrf_token},
    )


@router.get("/terms", response_class=HTMLResponse)
def terms_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Render Terms of Use including permission-to-scan requirement."""
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "terms.html",
        {"user": user, "csrf_token": csrf_token},
    )


@router.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt():
    """Allow indexing public/Academy pages and block private dashboards & APIs."""
    base = get_settings().BASE_URL
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Allow: /academy\n"
        "Allow: /demo\n"
        "Allow: /how-it-works\n"
        "Allow: /privacy\n"
        "Allow: /terms\n"
        "Disallow: /dashboard\n"
        "Disallow: /projects\n"
        "Disallow: /repos/\n"
        "Disallow: /scans/\n"
        "Disallow: /auth/\n"
        "Disallow: /api/\n"
        "Disallow: /webhooks/\n"
        f"Sitemap: {base}/sitemap.xml\n"
    )


@router.get("/sitemap.xml")
def sitemap_xml():
    """XML sitemap covering public pages and every Security Academy lesson."""
    base = get_settings().BASE_URL
    paths = [
        "/",
        "/demo",
        "/how-it-works",
        "/privacy",
        "/terms",
        "/academy",
        "/academy/glossary",
        "/academy/owasp-top-10",
        "/academy/checklist",
        "/academy/learning-path",
    ] + [f"/academy/rules/{rid}" for rid in sorted(RULES_CATALOG)]

    urls = "\n".join(f"  <url><loc>{base}{path}</loc></url>" for path in paths)
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{urls}\n"
        "</urlset>\n"
    )
    return Response(content=xml, media_type="application/xml")
