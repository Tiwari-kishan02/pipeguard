"""Shared scanner utilities: path classification, safe code snippets, and fingerprints."""

import hashlib
from pathlib import PurePosixPath

_TEST_OR_DOCS_DIRS = frozenset(
    {
        "test",
        "tests",
        "testing",
        "doc",
        "docs",
        "docs_src",
        "example",
        "examples",
        "sample",
        "samples",
        "fixture",
        "fixtures",
        "__tests__",
        "benchmarks",
        "demo",
        "tutorials",
        "scripts",
    }
)


def is_test_or_docs_path(rel_path: str) -> bool:
    """Return True if a repository-relative POSIX path belongs to tests, docs, or examples."""
    posix = PurePosixPath(rel_path.replace("\\", "/"))
    parts_lower = [p.lower() for p in posix.parts]
    if any(part in _TEST_OR_DOCS_DIRS for part in parts_lower[:-1]):
        return True
    name = parts_lower[-1] if parts_lower else ""
    if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
        return True
    return False


def make_snippet(content: str, line_number: int | None, max_len: int = 180) -> str | None:
    """Extract a single trimmed source line safely for UI display (never used for secrets)."""
    if not line_number or line_number < 1:
        return None
    lines = content.splitlines()
    if line_number > len(lines):
        return None
    raw = lines[line_number - 1].strip()
    if not raw:
        return None
    if len(raw) > max_len:
        return raw[: max_len - 3] + "..."
    return raw


def make_fingerprint(
    rule_id: str, file_path: str, line_number: int | None = None, preview: str | None = None
) -> str:
    """Create a stable fingerprint for before/after scan diffing."""
    basis = f"{rule_id}|{file_path}|{preview or ''}|{line_number or 0}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:24]
