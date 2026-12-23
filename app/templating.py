"""Jinja2 templating environment and UI badge helpers."""

from pathlib import Path

from fastapi.templating import Jinja2Templates

from app.rules.catalog import RULES_CATALOG, TOOLTIP_TEXT

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def severity_badge_classes(severity: str) -> str:
    """Return Tailwind CSS badge classes for a finding severity."""
    mapping = {
        "critical": "bg-rose-500/15 text-rose-300 border border-rose-500/40",
        "high": "bg-orange-500/15 text-orange-300 border border-orange-500/40",
        "medium": "bg-amber-500/15 text-amber-300 border border-amber-500/40",
        "low": "bg-sky-500/15 text-sky-300 border border-sky-500/40",
    }
    return mapping.get(severity, "bg-slate-700 text-slate-200 border border-slate-600")


def grade_badge_classes(grade: str | None) -> str:
    """Return Tailwind CSS badge classes for a security grade A-F."""
    mapping = {
        "A": "bg-emerald-500/15 text-emerald-300 border border-emerald-500/40",
        "B": "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40",
        "C": "bg-amber-500/15 text-amber-300 border border-amber-500/40",
        "D": "bg-orange-500/15 text-orange-300 border border-orange-500/40",
        "F": "bg-rose-500/15 text-rose-300 border border-rose-500/40",
    }
    return mapping.get(grade or "", "bg-slate-700/40 text-slate-300 border border-slate-600")


templates.env.globals["severity_badge_classes"] = severity_badge_classes
templates.env.globals["grade_badge_classes"] = grade_badge_classes
templates.env.globals["rule_count"] = len(RULES_CATALOG)
templates.env.globals["autofix_count"] = sum(
    1 for r in RULES_CATALOG.values() if r.autofix_available
)
templates.env.globals["tooltips"] = TOOLTIP_TEXT
