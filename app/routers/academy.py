"""Security Academy routes: rule lessons, glossary, OWASP Top 10, checklist, and progress."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.lesson_progress import LessonProgress
from app.models.repository import Repository
from app.models.user import User
from app.rules.catalog import (
    GLOSSARY,
    LEARNING_PATH,
    OWASP_TOP_10,
    RULES_CATALOG,
    SECURE_CHECKLIST,
    get_rule_meta,
    rules_for_owasp,
)
from app.services.auth import get_current_user_optional, require_current_user
from app.services.crypto import get_or_create_csrf_token, require_csrf
from app.templating import templates

router = APIRouter(prefix="/academy", tags=["academy"])


def _user_progress(db: Session, user: User | None) -> tuple[set[str], int]:
    if user is None:
        return set(), 0
    read_ids = set(
        db.scalars(select(LessonProgress.rule_id).where(LessonProgress.user_id == user.id)).all()
    )
    issues_fixed = (
        db.scalar(
            select(func.coalesce(func.sum(Repository.issues_fixed_total), 0)).where(
                Repository.user_id == user.id
            )
        )
        or 0
    )
    return read_ids, int(issues_fixed)


@router.get("", response_class=HTMLResponse)
def academy_index(
    request: Request,
    q: str = "",
    category: str = "all",
    severity: str = "all",
    autofix: str = "0",
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Render searchable, filterable Security Academy catalog with guide & progress."""
    csrf_token = get_or_create_csrf_token(request)
    read_ids, issues_fixed = _user_progress(db, user)

    all_rules = list(RULES_CATALOG.values())
    filtered = all_rules
    if category in {"security", "dependency", "config", "bug/quality"}:
        filtered = [r for r in filtered if r.category == category]
    if severity in {"critical", "high", "medium", "low", "info"}:
        filtered = [r for r in filtered if r.severity == severity]
    autofix_only = autofix in {"1", "true", "on", "yes"}
    if autofix_only:
        filtered = [r for r in filtered if r.autofix_available]
    query = q.strip().lower()
    if query:
        filtered = [
            r
            for r in filtered
            if query in r.title.lower()
            or query in r.rule_id.lower()
            or query in r.description.lower()
            or query in r.cwe.lower()
            or query in r.owasp.lower()
        ]

    return templates.TemplateResponse(
        request,
        "academy/index.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "rules": filtered,
            "total_rules": len(all_rules),
            "active_category": category,
            "active_severity": severity,
            "autofix_only": autofix_only,
            "search_query": q,
            "read_ids": read_ids,
            "issues_fixed": issues_fixed,
        },
    )


@router.get("/glossary", response_class=HTMLResponse)
def academy_glossary(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Beginner-friendly security glossary with links to related Academy lessons."""
    csrf_token = get_or_create_csrf_token(request)
    terms = [
        {**entry, "rule_objs": [get_rule_meta(rid) for rid in entry["rules"]]} for entry in GLOSSARY
    ]
    return templates.TemplateResponse(
        request,
        "academy/glossary.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "terms": terms,
        },
    )


@router.get("/owasp-top-10", response_class=HTMLResponse)
def academy_owasp(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """OWASP Top 10 explained in plain language with mapped PipeGuard rules."""
    csrf_token = get_or_create_csrf_token(request)
    read_ids, _ = _user_progress(db, user)
    items = [{**entry, "mapped_rules": rules_for_owasp(entry["code"])} for entry in OWASP_TOP_10]
    return templates.TemplateResponse(
        request,
        "academy/owasp.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "items": items,
            "read_ids": read_ids,
        },
    )


@router.get("/checklist", response_class=HTMLResponse)
def academy_checklist(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    """Secure full-stack Python checklist for FastAPI, Flask, and Django."""
    csrf_token = get_or_create_csrf_token(request)
    return templates.TemplateResponse(
        request,
        "academy/checklist.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "checklist": SECURE_CHECKLIST,
        },
    )


@router.get("/learning-path", response_class=HTMLResponse)
def academy_learning_path(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Full-stack Python + security learning roadmap linked to lessons."""
    csrf_token = get_or_create_csrf_token(request)
    read_ids, issues_fixed = _user_progress(db, user)
    stages = [
        {**stage, "rule_objs": [get_rule_meta(rid) for rid in stage["rules"]]}
        for stage in LEARNING_PATH
    ]
    return templates.TemplateResponse(
        request,
        "academy/learning_path.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "stages": stages,
            "read_ids": read_ids,
            "issues_fixed": issues_fixed,
            "total_rules": len(RULES_CATALOG),
        },
    )


@router.get("/rules/{rule_id}", response_class=HTMLResponse)
def academy_lesson(
    rule_id: str,
    request: Request,
    user: User | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Render detailed interactive lesson page for a specific PipeGuard rule."""
    if rule_id not in RULES_CATALOG and not rule_id.startswith(
        ("GHSA-", "PYSEC-", "CVE-", "OSV-", "RUSTSEC-", "GO-")
    ):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lesson not found.")

    rule = get_rule_meta(rule_id)
    csrf_token = get_or_create_csrf_token(request)
    read_ids, _ = _user_progress(db, user)
    completed = rule.rule_id in read_ids

    return templates.TemplateResponse(
        request,
        "academy/lesson.html",
        {
            "user": user,
            "csrf_token": csrf_token,
            "rule": rule,
            "completed": completed,
        },
    )


@router.post("/rules/{rule_id}/complete", dependencies=[Depends(require_csrf)])
def mark_lesson_complete(
    rule_id: str,
    request: Request,
    user: User = Depends(require_current_user),
    db: Session = Depends(get_db),
):
    """Mark an Academy lesson as read for the authenticated user."""
    rule = get_rule_meta(rule_id)
    existing = db.scalar(
        select(LessonProgress).where(
            LessonProgress.user_id == user.id,
            LessonProgress.rule_id == rule.rule_id,
        )
    )
    if existing is None:
        db.add(LessonProgress(user_id=user.id, rule_id=rule.rule_id))
        db.commit()

    return templates.TemplateResponse(
        request,
        "partials/lesson_complete_btn.html",
        {"rule": rule, "completed": True, "csrf_token": get_or_create_csrf_token(request)},
    )
