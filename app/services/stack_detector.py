"""Static repository technology stack detector (frameworks, frontend, infra, databases)."""

from pathlib import PurePosixPath

_PYTHON_FRAMEWORKS = {
    "fastapi": "FastAPI",
    "flask": "Flask",
    "django": "Django",
    "starlette": "Starlette",
}

_DB_MARKERS = {
    "sqlalchemy": "SQLAlchemy",
    "psycopg2": "PostgreSQL",
    "psycopg": "PostgreSQL",
    "asyncpg": "PostgreSQL",
    "pymysql": "MySQL",
    "mysqlclient": "MySQL",
    "sqlite3": "SQLite",
    "aiosqlite": "SQLite",
    "pymongo": "MongoDB",
    "motor": "MongoDB",
    "prisma": "Prisma",
    "redis": "Redis",
}

_JS_FRAMEWORKS = {
    "react": "React",
    "next": "Next.js",
    "vue": "Vue",
    "svelte": "Svelte",
    "htmx": "HTMX",
}


def detect_stack(files: list[tuple[str, str]]) -> list[str]:
    """Detect frameworks, frontend tech, databases, and infra from (rel_path, content) pairs."""
    detected: set[str] = set()
    has_python = False
    has_html = False
    has_js = False
    manifest_text_parts: list[str] = []

    for rel_path, content in files:
        lower_path = rel_path.lower().replace("\\", "/")
        name = PurePosixPath(lower_path).name

        if lower_path.endswith(".py"):
            has_python = True
        elif lower_path.endswith(".html"):
            has_html = True
        elif lower_path.endswith((".js", ".mjs", ".ts", ".tsx", ".jsx")):
            has_js = True
            if lower_path.endswith((".tsx", ".jsx")):
                detected.add("React")

        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            detected.add("Docker")
        if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
            detected.add("Docker Compose")
        if lower_path.startswith(".github/workflows/") and lower_path.endswith((".yml", ".yaml")):
            detected.add("GitHub Actions")
        if name == "alembic.ini":
            detected.add("Alembic")
        if name == "manage.py" and "django" in content.lower():
            detected.add("Django")
            detected.add("Django ORM")

        if name in {
            "requirements.txt",
            "requirements-dev.txt",
            "pyproject.toml",
            "package.json",
        } or (name.startswith("requirements") and name.endswith(".txt")):
            manifest_text_parts.append(content.lower())

        if name == "package.json":
            lower_c = content.lower()
            for key, label in _JS_FRAMEWORKS.items():
                if f'"{key}"' in lower_c:
                    detected.add(label)

        if lower_path.endswith(".html") and "htmx" in content.lower():
            detected.add("HTMX")

        if lower_path.endswith(".py"):
            sample = content[:4000].lower()
            if "from fastapi import" in sample or "import fastapi" in sample:
                detected.add("FastAPI")
            if "from flask import" in sample or "import flask" in sample:
                detected.add("Flask")
            if "from django" in sample or "import django" in sample:
                detected.add("Django")
                if "models.model" in sample:
                    detected.add("Django ORM")
            if "sqlalchemy" in sample:
                detected.add("SQLAlchemy")

    combined_manifests = "\n".join(manifest_text_parts)
    if combined_manifests:
        for key, label in _PYTHON_FRAMEWORKS.items():
            if key in combined_manifests:
                detected.add(label)
        for key, label in _DB_MARKERS.items():
            if key in combined_manifests:
                detected.add(label)

    if has_python or detected.intersection(
        {"FastAPI", "Flask", "Django", "Starlette", "SQLAlchemy"}
    ):
        detected.add("Python")
    if has_html and has_js and "React" not in detected and "Vue" not in detected:
        detected.add("Plain HTML/JS")
    elif (
        has_html
        and "Plain HTML/JS" not in detected
        and "React" not in detected
        and "Vue" not in detected
    ):
        detected.add("HTML")

    order = [
        "Python",
        "FastAPI",
        "Flask",
        "Django",
        "Starlette",
        "React",
        "Next.js",
        "Vue",
        "Svelte",
        "HTMX",
        "Plain HTML/JS",
        "HTML",
        "SQLAlchemy",
        "Django ORM",
        "Alembic",
        "PostgreSQL",
        "MySQL",
        "SQLite",
        "MongoDB",
        "Prisma",
        "Redis",
        "Docker",
        "Docker Compose",
        "GitHub Actions",
    ]
    return [item for item in order if item in detected]


_APP_ENTRYPOINT_NAMES = frozenset(
    {
        "manage.py",
        "wsgi.py",
        "asgi.py",
        "vercel.json",
        "procfile",
        "docker-compose.yml",
        "docker-compose.yaml",
    }
)


def is_library_repo(files: list[tuple[str, str]]) -> bool:
    """Return True for Python library/framework repos (no app entrypoint or Dockerfile)."""
    from app.scanners.common import is_test_or_docs_path

    has_packaging = False
    has_package_layout = False
    has_app_marker = False

    for rel_path, _ in files:
        norm = rel_path.replace("\\", "/").lower()
        name = PurePosixPath(norm).name
        if name in {"pyproject.toml", "setup.py", "setup.cfg"}:
            has_packaging = True
        if norm.startswith("src/") or (
            name == "__init__.py" and "/" in norm and not is_test_or_docs_path(norm)
        ):
            has_package_layout = True
        if not is_test_or_docs_path(norm) and (
            name == "dockerfile"
            or name.startswith("dockerfile.")
            or name.endswith(".dockerfile")
            or name in _APP_ENTRYPOINT_NAMES
            or norm in {"app/main.py", "api/index.py", "main.py", "server.py"}
        ):
            has_app_marker = True

    return has_packaging and has_package_layout and not has_app_marker
