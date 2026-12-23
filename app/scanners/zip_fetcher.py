"""Safe GitHub zipball downloader and extractor with serverless resource limits."""

import os
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

import httpx

from app.config import get_settings
from app.schemas.scan import parse_github_repo_input

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        "vendor",
        "coverage",
    }
)

BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".svgz",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mov",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".wasm",
        ".sqlite",
        ".db",
    }
)


class ScanError(Exception):
    """Base error raised when fetching or extracting a repository fails."""


class ScanLimitError(ScanError):
    """Raised when a repository exceeds hard serverless scan limits."""


def _tmp_base_dir() -> str | None:
    """Use /tmp explicitly when available (Linux/Vercel), otherwise OS default."""
    return "/tmp" if os.path.isdir("/tmp") else None


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    """Detect POSIX symlink entries inside a zip archive."""
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000


def _strip_github_root(members: list[zipfile.ZipInfo]) -> bool:
    """Return True if all non-empty archive entries share a single top-level directory."""
    roots: set[str] = set()
    for info in members:
        parts = PurePosixPath(info.filename).parts
        if not parts:
            continue
        roots.add(parts[0])
        if len(roots) > 1:
            return False
    return len(roots) == 1


def _is_binary_bytes(sample: bytes) -> bool:
    """Heuristic check for binary files using null-byte and UTF-8 validation."""
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def extract_zip_safely(
    zip_path: Path,
    dest_dir: Path,
    max_files: int | None = None,
    max_file_bytes: int | None = None,
    max_total_uncompressed: int | None = None,
    skipped_counter: list[int] | None = None,
) -> list[tuple[str, Path]]:
    """Safely extract scannable text files from a zip archive.

    Enforces zip-slip prevention, zip-bomb uncompressed limits, symlink rejection,
    ignored directories, binary file skipping, file size caps, and max file count.

    Returns a list of ``(repo_relative_posix_path, extracted_file_path)`` pairs.
    """
    settings = get_settings()
    file_limit = max_files if max_files is not None else settings.MAX_FILES_SCANNED
    size_limit = max_file_bytes if max_file_bytes is not None else settings.MAX_FILE_BYTES
    total_limit = (
        max_total_uncompressed if max_total_uncompressed is not None else settings.MAX_ZIP_BYTES * 4
    )

    dest_resolved = dest_dir.resolve()
    extracted: list[tuple[str, Path]] = []
    running_uncompressed = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            declared_total = sum(max(0, info.file_size) for info in infos)
            if declared_total > total_limit:
                raise ScanLimitError(
                    "Archive uncompressed size exceeds the safety limit (zip-bomb protection)."
                )

            strip_root = _strip_github_root(infos)

            for info in infos:
                if info.is_dir():
                    continue
                if _is_symlink(info):
                    continue

                raw_posix = PurePosixPath(info.filename.replace("\\", "/"))
                if raw_posix.is_absolute() or ".." in raw_posix.parts:
                    raise ScanError("Unsafe path detected in archive (zip-slip protection).")

                if strip_root and len(raw_posix.parts) > 1:
                    parts = raw_posix.parts[1:]
                else:
                    parts = raw_posix.parts
                if not parts:
                    continue
                if any(part in IGNORED_DIRS for part in parts[:-1]):
                    continue

                rel_posix = PurePosixPath(*parts)
                if rel_posix.suffix.lower() in BINARY_EXTENSIONS:
                    continue

                if info.file_size > size_limit:
                    continue

                target = (dest_resolved / Path(*parts)).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ScanError("Unsafe path detected in archive (zip-slip protection).")

                if len(extracted) >= file_limit:
                    if skipped_counter is not None:
                        skipped_counter[0] += 1
                        continue
                    raise ScanLimitError(
                        f"Repository exceeds the maximum of {file_limit} scannable files."
                    )

                target.parent.mkdir(parents=True, exist_ok=True)
                actual_size = 0
                first_chunk = b""
                skip_file = False

                with zf.open(info, "r") as src, target.open("wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        if not first_chunk:
                            first_chunk = chunk[:8192]
                            if _is_binary_bytes(first_chunk):
                                skip_file = True
                                break
                        actual_size += len(chunk)
                        running_uncompressed += len(chunk)
                        if actual_size > size_limit:
                            skip_file = True
                            break
                        if running_uncompressed > total_limit:
                            raise ScanLimitError(
                                "Archive uncompressed size exceeds safety limit "
                                "(zip-bomb protection)."
                            )
                        dst.write(chunk)

                if skip_file:
                    target.unlink(missing_ok=True)
                    continue

                extracted.append((rel_posix.as_posix(), target))
    except zipfile.BadZipFile as exc:
        raise ScanError("Downloaded repository archive is invalid or corrupted.") from exc

    return extracted


@contextmanager
def fetch_and_extract_repo(
    repo_full_name: str,
    ref: str | None = None,
    token: str | None = None,
    client: httpx.Client | None = None,
    warnings_out: list[str] | None = None,
) -> Iterator[list[tuple[str, Path]]]:
    """Download GitHub zipball to /tmp, yield extracted files, and delete afterwards."""
    normalized = parse_github_repo_input(repo_full_name)
    settings = get_settings()

    url = f"https://api.github.com/repos/{normalized}/zipball"
    if ref:
        url = f"{url}/{ref}"

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "PipeGuard-Scanner/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    owns_client = client is None
    http = client or httpx.Client(
        timeout=settings.HTTP_TIMEOUT_SECONDS,
        follow_redirects=True,
    )

    with tempfile.TemporaryDirectory(prefix="pipeguard_", dir=_tmp_base_dir()) as tmp_dir:
        tmp_path = Path(tmp_dir)
        zip_path = tmp_path / "repo.zip"
        extract_dir = tmp_path / "src"
        extract_dir.mkdir(parents=True, exist_ok=True)

        try:
            with http.stream("GET", url, headers=headers) as resp:
                if resp.status_code == 404:
                    raise ScanError(
                        f"Repository '{normalized}' was not found or is private without access."
                    )
                if resp.status_code == 409:
                    raise ScanError(
                        f"Repository '{normalized}' appears to be empty (no commits yet)."
                    )
                rl_remaining = resp.headers.get("x-ratelimit-remaining", "")
                if resp.status_code == 429 or (resp.status_code == 403 and rl_remaining == "0"):
                    raise ScanError(
                        "GitHub API rate limit reached. Please wait a few minutes and try again."
                    )
                if resp.status_code == 401 or resp.status_code == 403:
                    raise ScanError(
                        "GitHub denied access to this repository (check token permissions)."
                    )
                if resp.status_code >= 400:
                    raise ScanError(
                        f"GitHub returned HTTP {resp.status_code} while downloading archive."
                    )

                content_length = resp.headers.get("content-length")
                if content_length:
                    try:
                        if int(content_length) > settings.MAX_ZIP_BYTES:
                            raise ScanLimitError(
                                "Repository archive exceeds the 25 MB maximum download size."
                            )
                    except ValueError:
                        pass

                downloaded = 0
                with zip_path.open("wb") as out_file:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        downloaded += len(chunk)
                        if downloaded > settings.MAX_ZIP_BYTES:
                            raise ScanLimitError(
                                "Repository archive exceeds the 25 MB maximum download size."
                            )
                        out_file.write(chunk)
        except httpx.TimeoutException as exc:
            raise ScanError("Timed out while downloading repository archive from GitHub.") from exc
        except httpx.HTTPError as exc:
            raise ScanError("Network error while communicating with GitHub.") from exc
        finally:
            if owns_client:
                http.close()

        skipped = [0]
        files = extract_zip_safely(
            zip_path=zip_path,
            dest_dir=extract_dir,
            skipped_counter=skipped if warnings_out is not None else None,
        )
        if warnings_out is not None and skipped[0] > 0:
            settings_max = get_settings().MAX_FILES_SCANNED
            warnings_out.append(
                f"Partial scan: scanned the first {settings_max} files and skipped "
                f"{skipped[0]} additional file(s) to stay within serverless limits."
            )
        if warnings_out is not None and not files:
            warnings_out.append("Repository appears empty or contains no scannable text files.")
        zip_path.unlink(missing_ok=True)
        yield files
