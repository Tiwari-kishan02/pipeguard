"""Unit tests for safe zipball extraction, zip-slip/zip-bomb protection, and scan limits."""

import io
import zipfile
from pathlib import Path

import httpx
import pytest

from app.scanners.zip_fetcher import (
    ScanError,
    ScanLimitError,
    extract_zip_safely,
    fetch_and_extract_repo,
)


def _build_zip(tmp_path: Path, entries: dict[str, bytes]) -> Path:
    zip_path = tmp_path / "archive.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return zip_path


def test_extract_zip_strips_root_skips_ignored_and_binary(tmp_path: Path):
    """Extraction strips GitHub root folder, skips node_modules/.git and binary files."""
    zip_path = _build_zip(
        tmp_path,
        {
            "owner-repo-sha/app/main.py": b"print('hello')\n",
            "owner-repo-sha/node_modules/pkg/index.js": b"console.log(1)\n",
            "owner-repo-sha/.git/config": b"[core]\n",
            "owner-repo-sha/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00",
            "owner-repo-sha/binary.dat": b"abc\x00def",
        },
    )
    dest = tmp_path / "out"
    files = extract_zip_safely(zip_path, dest)
    rel_paths = [rel for rel, _ in files]
    assert rel_paths == ["app/main.py"]


def test_extract_zip_blocks_zip_slip(tmp_path: Path):
    """Traversal paths like ../evil.txt are rejected."""
    zip_path = _build_zip(
        tmp_path,
        {
            "../../evil.txt": b"pwned",
        },
    )
    with pytest.raises(ScanError, match="zip-slip"):
        extract_zip_safely(zip_path, tmp_path / "out")


def test_extract_zip_blocks_zip_bomb(tmp_path: Path):
    """Archives exceeding the uncompressed size threshold raise ScanLimitError."""
    zip_path = _build_zip(
        tmp_path,
        {
            "repo/big.txt": b"A" * 200_000,
        },
    )
    with pytest.raises(ScanLimitError, match="zip-bomb"):
        extract_zip_safely(zip_path, tmp_path / "out", max_total_uncompressed=50_000)


def test_extract_zip_enforces_max_files_limit(tmp_path: Path):
    """Exceeding max scannable file count raises ScanLimitError."""
    entries = {f"repo/file_{i}.py": b"x = 1\n" for i in range(6)}
    zip_path = _build_zip(tmp_path, entries)
    with pytest.raises(ScanLimitError, match="maximum of 5 scannable files"):
        extract_zip_safely(zip_path, tmp_path / "out", max_files=5)


def test_extract_zip_skips_oversized_single_file(tmp_path: Path):
    """Individual files larger than max_file_bytes are skipped safely."""
    zip_path = _build_zip(
        tmp_path,
        {
            "repo/small.py": b"a = 1\n",
            "repo/huge.json": b"{}" * 500,
        },
    )
    files = extract_zip_safely(zip_path, tmp_path / "out", max_file_bytes=200)
    assert [rel for rel, _ in files] == ["small.py"]


def test_fetch_repo_enforces_zip_size_limit_and_cleans_up():
    """Streaming zipball download aborts cleanly when exceeding MAX_ZIP_BYTES."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("owner-repo-123/README.md", b"# Hello")
    valid_zip = buf.getvalue()

    def oversize_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-length": str(30 * 1024 * 1024)},
            content=valid_zip,
        )

    client = httpx.Client(transport=httpx.MockTransport(oversize_handler))
    with pytest.raises(ScanLimitError, match="25 MB"):
        with fetch_and_extract_repo("owner/repo", client=client):
            pass
