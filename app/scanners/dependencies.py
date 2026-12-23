"""Dependency vulnerability scanner parsing Python/Node manifests and querying OSV.dev."""

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

import httpx

from app.config import get_settings
from app.rules.catalog import get_rule_meta
from app.scanners.common import is_test_or_docs_path, make_fingerprint
from app.schemas.scan import FindingItem, Severity

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
MAX_OSV_DETAIL_FETCHES = 10

_REQ_PINNED_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)")
_SEMVER_PIN_RE = re.compile(r"^[~^=]?\s*(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)$")


@dataclass(frozen=True)
class PackageDependency:
    """Pinned package dependency extracted from a manifest."""

    ecosystem: str  # "PyPI" or "npm"
    name: str
    version: str
    file_path: str
    line_number: int | None


def is_dependency_manifest(rel_path: str) -> bool:
    """Return True if file is a supported Python or npm dependency manifest."""
    name = PurePosixPath(rel_path).name.lower()
    if name in {"package.json", "package-lock.json"}:
        return True
    if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
        return True
    return False


def parse_requirements_txt(file_path: str, content: str) -> list[PackageDependency]:
    """Extract strictly pinned (==) packages from requirements.txt."""
    deps: list[PackageDependency] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--", "git+", "http://", "https://")):
            continue
        match = _REQ_PINNED_RE.match(line)
        if match:
            deps.append(
                PackageDependency(
                    ecosystem="PyPI",
                    name=match.group(1),
                    version=match.group(2),
                    file_path=file_path,
                    line_number=line_no,
                )
            )
    return deps


def parse_package_json(file_path: str, content: str) -> list[PackageDependency]:
    """Extract pinned or single-version semver dependencies from package.json."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []

    deps: list[PackageDependency] = []
    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name, raw_ver in block.items():
            if not isinstance(pkg_name, str) or not isinstance(raw_ver, str):
                continue
            ver_match = _SEMVER_PIN_RE.match(raw_ver.strip())
            if ver_match:
                deps.append(
                    PackageDependency(
                        ecosystem="npm",
                        name=pkg_name,
                        version=ver_match.group(1),
                        file_path=file_path,
                        line_number=None,
                    )
                )
    return deps


def parse_package_lock_json(file_path: str, content: str) -> list[PackageDependency]:
    """Extract pinned npm packages from package-lock.json (v1, v2, or v3)."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []

    deps: list[PackageDependency] = []
    seen: set[tuple[str, str]] = set()

    # Lockfile v2/v3 format: "packages": {"node_modules/lodash": {"version": "4.17.20"}}
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_key, meta in packages.items():
            if not pkg_key or not isinstance(meta, dict):
                continue
            if "node_modules/" not in pkg_key:
                continue
            pkg_name = pkg_key.rsplit("node_modules/", 1)[-1]
            version = meta.get("version")
            if pkg_name and isinstance(version, str) and (pkg_name, version) not in seen:
                seen.add((pkg_name, version))
                deps.append(
                    PackageDependency(
                        ecosystem="npm",
                        name=pkg_name,
                        version=version,
                        file_path=file_path,
                        line_number=None,
                    )
                )

    # Lockfile v1 format fallback: "dependencies": {"lodash": {"version": "4.17.20"}}
    def _walk_v1(node: dict) -> None:
        for pkg_name, meta in node.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if isinstance(version, str) and (pkg_name, version) not in seen:
                seen.add((pkg_name, version))
                deps.append(
                    PackageDependency(
                        ecosystem="npm",
                        name=pkg_name,
                        version=version,
                        file_path=file_path,
                        line_number=None,
                    )
                )
            nested = meta.get("dependencies")
            if isinstance(nested, dict):
                _walk_v1(nested)

    if not deps and isinstance(data.get("dependencies"), dict):
        _walk_v1(data["dependencies"])

    return deps


def parse_dependencies(file_path: str, content: str) -> list[PackageDependency]:
    """Dispatch dependency parsing based on manifest filename."""
    name = PurePosixPath(file_path).name.lower()
    if name == "package.json":
        return parse_package_json(file_path, content)
    if name == "package-lock.json":
        return parse_package_lock_json(file_path, content)
    if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
        return parse_requirements_txt(file_path, content)
    return []


def map_cvss_to_severity(score: float | None, label: str | None = None) -> Severity:
    """Map numeric CVSS score or textual severity label to PipeGuard severity."""
    if label:
        upper = label.strip().upper()
        if upper == "CRITICAL":
            return "critical"
        if upper == "HIGH":
            return "high"
        if upper in {"MODERATE", "MEDIUM"}:
            return "medium"
        if upper == "LOW":
            return "low"

    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    return "medium"


def _extract_osv_severity(vuln: dict) -> Severity:
    """Extract normalized severity from an OSV vulnerability object."""
    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        raw_sev = db_specific.get("severity")
        if isinstance(raw_sev, str):
            return map_cvss_to_severity(None, raw_sev)

    severities = vuln.get("severity")
    if isinstance(severities, list):
        for entry in severities:
            if not isinstance(entry, dict):
                continue
            score_val = entry.get("score")
            if isinstance(score_val, int | float):
                return map_cvss_to_severity(float(score_val))
            if isinstance(score_val, str):
                try:
                    return map_cvss_to_severity(float(score_val))
                except ValueError:
                    pass

    return "medium"


def _extract_fixed_version(vuln: dict, pkg_name: str) -> str | None:
    """Extract the earliest fixed version from OSV affected ranges if available."""
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return None
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package") or {}
        if pkg.get("name") and pkg.get("name").lower() != pkg_name.lower():
            continue
        for r in entry.get("ranges") or []:
            for ev in r.get("events") or []:
                if isinstance(ev, dict) and "fixed" in ev:
                    return str(ev["fixed"])
    return None


def scan_dependencies_with_osv(
    dependencies: list[PackageDependency],
    client: httpx.Client | None = None,
    warnings_out: list[str] | None = None,
) -> list[FindingItem]:
    """Query OSV.dev querybatch in a single request and return normalized findings."""
    if not dependencies:
        return []

    # Deduplicate (ecosystem, name, version) for batch query efficiency
    unique_keys: list[tuple[str, str, str]] = []
    deps_by_key: dict[tuple[str, str, str], list[PackageDependency]] = {}
    for dep in dependencies:
        key = (dep.ecosystem, dep.name, dep.version)
        if key not in deps_by_key:
            unique_keys.append(key)
            deps_by_key[key] = []
        deps_by_key[key].append(dep)

    payload = {
        "queries": [
            {"package": {"ecosystem": eco, "name": name}, "version": ver}
            for eco, name, ver in unique_keys
        ]
    }

    settings = get_settings()
    owns_client = client is None
    http = client or httpx.Client(timeout=settings.OSV_TIMEOUT_SECONDS)

    try:
        resp = http.post(OSV_QUERYBATCH_URL, json=payload)
        resp.raise_for_status()
        data = resp.json()

        results = data.get("results")
        if not isinstance(results, list):
            return []

        # OSV /v1/querybatch returns minimal {id, modified} objects; enrich up to
        # MAX_OSV_DETAIL_FETCHES unique IDs so real scans show severities & fixed versions.
        detail_cache: dict[str, dict] = {}
        ids_to_fetch: list[str] = []
        for result in results:
            vulns = result.get("vulns") if isinstance(result, dict) else None
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = vuln.get("id")
                has_metadata = bool(
                    vuln.get("summary") or vuln.get("database_specific") or vuln.get("severity")
                )
                if (
                    isinstance(vuln_id, str)
                    and vuln_id
                    and not has_metadata
                    and vuln_id not in detail_cache
                    and vuln_id not in ids_to_fetch
                    and len(ids_to_fetch) < MAX_OSV_DETAIL_FETCHES
                ):
                    ids_to_fetch.append(vuln_id)

        for vuln_id in ids_to_fetch:
            try:
                detail_resp = http.get(
                    OSV_VULN_URL.format(vuln_id=vuln_id),
                    timeout=min(4.0, settings.OSV_TIMEOUT_SECONDS),
                )
                if detail_resp.status_code == 200:
                    detail_data = detail_resp.json()
                    if isinstance(detail_data, dict):
                        detail_cache[vuln_id] = detail_data
            except httpx.HTTPError:
                continue
    except httpx.HTTPError:
        if warnings_out is not None:
            warnings_out.append(
                "OSV.dev dependency database timed out or was unreachable — "
                "scan completed without dependency advisory results."
            )
        return []
    finally:
        if owns_client:
            http.close()

    findings: list[FindingItem] = []
    for key, result in zip(unique_keys, results, strict=False):
        vulns = result.get("vulns") if isinstance(result, dict) else None
        if not isinstance(vulns, list):
            continue

        eco, name, ver = key
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("id") or "OSV-UNKNOWN")
            enriched = detail_cache.get(vuln_id, vuln)
            severity = _extract_osv_severity(enriched)
            summary = str(
                enriched.get("summary") or f"Known vulnerability {vuln_id} in {name}=={ver}"
            )
            fixed_ver = _extract_fixed_version(enriched, name)
            fix_hint = (
                f"Upgrade {name} to version {fixed_ver} or newer."
                if fixed_ver
                else f"Upgrade {name} to a patched release listed in advisory {vuln_id}."
            )

            dep_meta = get_rule_meta(vuln_id)
            for dep in deps_by_key[key]:
                preview = f"{name}=={ver}" if eco == "PyPI" else f"{name}@{ver}"
                in_td = is_test_or_docs_path(dep.file_path)
                dep_sev: Severity = "low" if in_td else severity
                note = (
                    "Located in tests/docs/examples — downgraded to low severity."
                    if in_td
                    else None
                )
                can_autofix = bool(
                    fixed_ver
                    and eco == "PyPI"
                    and dep.file_path.lower().endswith(".txt")
                    and not in_td
                )
                findings.append(
                    FindingItem(
                        scanner_type="dependency",
                        rule_id=vuln_id,
                        severity=dep_sev,
                        category="dependency",
                        cwe=dep_meta.cwe,
                        owasp=dep_meta.owasp,
                        file_path=dep.file_path,
                        line_number=dep.line_number,
                        masked_preview=preview,
                        code_snippet=preview,
                        autofix_available=can_autofix,
                        in_test_or_docs=in_td,
                        note=note,
                        fingerprint=make_fingerprint(
                            vuln_id, dep.file_path, dep.line_number, preview
                        ),
                        description=f"[{eco}] {name} {ver}: {summary}",
                        fix_suggestion=fix_hint,
                    )
                )

    return findings
