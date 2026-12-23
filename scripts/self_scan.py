"""Dogfooding self-scan: run PipeGuard's own static engines on this repository."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.scanners.runner import scan_extracted_files  # noqa: E402


def _tracked_files() -> list[tuple[str, Path]]:
    """Scan only git-tracked repository files so local untracked .env files are ignored."""
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    files: list[tuple[str, Path]] = []
    for rel_str in proc.stdout.splitlines():
        rel_str = rel_str.strip()
        if not rel_str:
            continue
        path = ROOT / rel_str
        if not path.is_file():
            continue
        if path.suffix.lower() in {".png", ".svg", ".db", ".sqlite", ".pyc", ".ico"}:
            continue
        if path.stat().st_size > 500 * 1024:
            continue
        files.append((rel_str.replace("\\", "/"), path))
    return files


def main() -> int:
    files = _tracked_files()
    result = scan_extracted_files(files)
    critical = [f for f in result.findings if f.severity == "critical" and not f.in_test_or_docs]
    print(
        f"Self-scan: files={result.files_scanned} score={result.breakdown.score} "
        f"grade={result.breakdown.grade} critical_prod={len(critical)}"
    )
    if result.warnings:
        for w in result.warnings:
            print(f"WARNING: {w}")
    for f in critical:
        print(f"CRITICAL: {f.rule_id} @ {f.file_path}:{f.line_number} — {f.description}")
    return 1 if critical else 0


if __name__ == "__main__":
    raise SystemExit(main())
