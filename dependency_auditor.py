#!/usr/bin/env python3
"""
Watchman Dependency Auditor (stdlib-only, cross-platform).
----------------------------------------------------------
Read-only vulnerability scanner for Python (PyPI), JavaScript (npm), and Rust
(crates.io) dependency manifests inside Watchman's watched directories.
Uses the free, keyless OSV.dev REST API via stdlib `urllib.request`.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Literal, TypedDict

try:
    import tomllib  # Python 3.11+
except ImportError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

FindingSeverity = Literal["critical", "high", "medium", "info"]
AuditStatus = Literal["ok", "needs_attention", "unknown"]

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"
DEFAULT_TIMEOUT_SECONDS = 15
MAX_BATCH_SIZE = 100
MAX_DETAIL_FETCHES = 25
MAX_MANIFESTS = 200
DEFAULT_IGNORE_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "target", "dist", "build"}


@dataclass(frozen=True)
class DependencyEntry:
    ecosystem: str
    name: str
    version: str
    manifest: str


class DependencyFinding(TypedDict):
    id: str
    vuln_id: str
    ecosystem: str
    package: str
    version: str
    severity: FindingSeverity
    fixed_version: str
    summary: str
    manifests: list[str]
    detail_de: str
    detail_en: str


class DependencyReport(TypedDict):
    checked_at: str
    source: str
    status: AuditStatus
    read_only: bool
    offline: bool
    manifests_scanned: list[str]
    dependencies_checked: int
    unpinned_count: int
    findings: list[DependencyFinding]
    summary: dict[FindingSeverity, int]
    note: str


# ---------------------------------------------------------------------------
# Manifest Discovery & Parsing (Python 3.10+ stdlib-only)
# ---------------------------------------------------------------------------

_REQ_PIN_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]+\])?"
    r"\s*===\s*(?P<v3>[A-Za-z0-9.*+!-]+)"
    r"|^\s*(?P<name2>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[^\]]+\])?"
    r"\s*==\s*(?P<v2>[A-Za-z0-9.*+!-]+)"
)
_REQ_ANY_PKG_RE = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9._-]*")
_EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
_TOML_PKG_BLOCK_RE = re.compile(r"(?m)^\[\[package\]\]\s*$")
_TOML_KV_RE = re.compile(r'^\s*(?P<k>name|version)\s*=\s*"(?P<v>[^"]+)"')


def is_dependency_manifest(path: str | Path) -> bool:
    name = Path(path).name.lower()
    if name in {"pyproject.toml", "poetry.lock", "package-lock.json", "package.json", "cargo.lock"}:
        return True
    return name.startswith("requirements") and name.endswith(".txt")


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_requirements_txt(content: str, manifest_label: str) -> tuple[list[DependencyEntry], int]:
    entries: list[DependencyEntry] = []
    unpinned = 0
    for raw_line in content.splitlines():
        # Strip inline comments and environment markers
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith(("-", "--", "git+", "http://", "https://", "file:")):
            continue
        match = _REQ_PIN_RE.match(line)
        if match:
            name = match.group("name") or match.group("name2") or ""
            version = match.group("v3") or match.group("v2") or ""
            if name and version and "*" not in version:
                entries.append(
                    DependencyEntry(
                        ecosystem="PyPI",
                        name=_normalize_pypi_name(name),
                        version=version,
                        manifest=manifest_label,
                    )
                )
            else:
                unpinned += 1
        elif _REQ_ANY_PKG_RE.match(line):
            unpinned += 1
    return entries, unpinned


def _parse_toml_lockfile(
    content: str,
    ecosystem: str,
    manifest_label: str,
) -> tuple[list[DependencyEntry], int]:
    entries: list[DependencyEntry] = []
    if tomllib is not None:
        try:
            data = tomllib.loads(content)
            packages = data.get("package", [])
            if isinstance(packages, list):
                for pkg in packages:
                    if not isinstance(pkg, dict):
                        continue
                    name = pkg.get("name")
                    version = pkg.get("version")
                    if isinstance(name, str) and isinstance(version, str) and name and version:
                        norm_name = _normalize_pypi_name(name) if ecosystem == "PyPI" else name
                        entries.append(
                            DependencyEntry(
                                ecosystem=ecosystem,
                                name=norm_name,
                                version=version,
                                manifest=manifest_label,
                            )
                        )
            return entries, 0
        except Exception:
            pass

    # Regex fallback for Python 3.10 (no stdlib tomllib)
    blocks = _TOML_PKG_BLOCK_RE.split(content)
    for block in blocks[1:]:
        pkg_name = ""
        pkg_version = ""
        for line in block.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                break
            kv = _TOML_KV_RE.match(line)
            if kv:
                if kv.group("k") == "name" and not pkg_name:
                    pkg_name = kv.group("v")
                elif kv.group("k") == "version" and not pkg_version:
                    pkg_version = kv.group("v")
        if pkg_name and pkg_version:
            norm_name = _normalize_pypi_name(pkg_name) if ecosystem == "PyPI" else pkg_name
            entries.append(
                DependencyEntry(
                    ecosystem=ecosystem,
                    name=norm_name,
                    version=pkg_version,
                    manifest=manifest_label,
                )
            )
    return entries, 0


def _parse_pyproject_toml(content: str, manifest_label: str) -> tuple[list[DependencyEntry], int]:
    entries: list[DependencyEntry] = []
    unpinned = 0

    if tomllib is not None:
        try:
            data = tomllib.loads(content)
        except Exception:
            return [], 0
        project = data.get("project")
        if isinstance(project, dict):
            deps = project.get("dependencies", [])
            if isinstance(deps, list):
                for spec in deps:
                    if isinstance(spec, str):
                        parsed, u = _parse_requirements_txt(spec, manifest_label)
                        entries.extend(parsed)
                        unpinned += u
            opt = project.get("optional-dependencies", {})
            if isinstance(opt, dict):
                for group_deps in opt.values():
                    if isinstance(group_deps, list):
                        for spec in group_deps:
                            if isinstance(spec, str):
                                parsed, u = _parse_requirements_txt(spec, manifest_label)
                                entries.extend(parsed)
                                unpinned += u
        tool = data.get("tool")
        if isinstance(tool, dict):
            poetry = tool.get("poetry")
            if isinstance(poetry, dict):
                pdeps = poetry.get("dependencies", {})
                if isinstance(pdeps, dict):
                    for name, spec in pdeps.items():
                        if name.lower() == "python":
                            continue
                        ver = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
                        if isinstance(ver, str) and _EXACT_SEMVER_RE.match(ver.strip()):
                            entries.append(
                                DependencyEntry(
                                    ecosystem="PyPI",
                                    name=_normalize_pypi_name(name),
                                    version=ver.strip(),
                                    manifest=manifest_label,
                                )
                            )
                        else:
                            unpinned += 1
        return entries, unpinned

    # Lightweight Python 3.10 fallback for [project].dependencies & [tool.poetry.dependencies]
    section = ""
    in_deps_array = False
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            in_deps_array = False
            continue
        if section == "project":
            if re.match(r"^dependencies\s*=\s*\[", line):
                in_deps_array = "]" not in line
                inner = line.split("[", 1)[1].split("]", 1)[0]
                for item in re.findall(r'["\']([^"\']+)["\']', inner):
                    parsed, u = _parse_requirements_txt(item, manifest_label)
                    entries.extend(parsed)
                    unpinned += u
            elif in_deps_array:
                if "]" in line:
                    in_deps_array = False
                for item in re.findall(r'["\']([^"\']+)["\']', line):
                    parsed, u = _parse_requirements_txt(item, manifest_label)
                    entries.extend(parsed)
                    unpinned += u
        elif section == "tool.poetry.dependencies":
            m = re.match(r'^([A-Za-z0-9._-]+)\s*=\s*"([^"]+)"', line)
            if m and m.group(1).lower() != "python":
                if _EXACT_SEMVER_RE.match(m.group(2).strip()):
                    entries.append(
                        DependencyEntry(
                            ecosystem="PyPI",
                            name=_normalize_pypi_name(m.group(1)),
                            version=m.group(2).strip(),
                            manifest=manifest_label,
                        )
                    )
                else:
                    unpinned += 1
    return entries, unpinned


def _parse_package_json(content: str, manifest_label: str) -> tuple[list[DependencyEntry], int]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return [], 0
    if not isinstance(data, dict):
        return [], 0
    entries: list[DependencyEntry] = []
    unpinned = 0
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        section = data.get(key)
        if not isinstance(section, dict):
            continue
        for name, version in section.items():
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            ver = version.strip()
            if _EXACT_SEMVER_RE.match(ver):
                entries.append(
                    DependencyEntry(
                        ecosystem="npm",
                        name=name,
                        version=ver,
                        manifest=manifest_label,
                    )
                )
            else:
                unpinned += 1
    return entries, unpinned


def _parse_package_lock_json(content: str, manifest_label: str) -> tuple[list[DependencyEntry], int]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return [], 0
    if not isinstance(data, dict):
        return [], 0
    entries: list[DependencyEntry] = []
    # Lockfile v2 / v3
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            version = info.get("version")
            if not isinstance(version, str) or not version:
                continue
            name = info.get("name")
            if not isinstance(name, str) or not name:
                if "node_modules/" in pkg_path:
                    name = pkg_path.rsplit("node_modules/", 1)[1]
                else:
                    continue
            entries.append(
                DependencyEntry(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    manifest=manifest_label,
                )
            )
        return entries, 0

    # Lockfile v1 fallback
    def _walk_v1(deps_obj: object) -> None:
        if not isinstance(deps_obj, dict):
            return
        for name, info in deps_obj.items():
            if not isinstance(info, dict):
                continue
            version = info.get("version")
            if isinstance(name, str) and isinstance(version, str) and version:
                entries.append(
                    DependencyEntry(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        manifest=manifest_label,
                    )
                )
            if "dependencies" in info:
                _walk_v1(info["dependencies"])

    _walk_v1(data.get("dependencies"))
    return entries, 0


def parse_manifest(path: Path) -> tuple[list[DependencyEntry], int]:
    """Parses a single dependency manifest file into pinned DependencyEntry items."""
    name = path.name.lower()
    content = path.read_text(encoding="utf-8", errors="replace")
    label = str(path)
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements_txt(content, label)
    if name == "pyproject.toml":
        return _parse_pyproject_toml(content, label)
    if name == "poetry.lock":
        return _parse_toml_lockfile(content, "PyPI", label)
    if name == "cargo.lock":
        return _parse_toml_lockfile(content, "crates.io", label)
    if name == "package-lock.json":
        return _parse_package_lock_json(content, label)
    if name == "package.json":
        return _parse_package_json(content, label)
    return [], 0


def discover_manifests(
    folders: list[Path],
    *,
    ignore_dirs: set[str] | None = None,
    max_manifests: int = MAX_MANIFESTS,
) -> list[Path]:
    """Finds supported dependency manifests inside the given folders."""
    skip = ignore_dirs if ignore_dirs is not None else DEFAULT_IGNORE_DIRS
    found: list[Path] = []
    seen: set[Path] = set()
    for folder in folders:
        root = folder.expanduser().resolve()
        if not root.exists():
            continue
        if root.is_file():
            if is_dependency_manifest(root) and root not in seen:
                seen.add(root)
                found.append(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in skip)
            for fname in sorted(filenames):
                candidate = Path(dirpath) / fname
                if is_dependency_manifest(candidate) and candidate not in seen:
                    seen.add(candidate)
                    found.append(candidate)
                    if len(found) >= max_manifests:
                        return found
    return found


# ---------------------------------------------------------------------------
# OSV.dev API Querying & Severity Extraction
# ---------------------------------------------------------------------------


def _http_post_json(url: str, payload: dict[str, object], timeout: int) -> dict[str, object]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Watchman-Dependency-Auditor/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_get_json(url: str, timeout: int) -> dict[str, object]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Watchman-Dependency-Auditor/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract_severity(vuln: dict[str, object]) -> FindingSeverity:
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        sev = str(db_spec.get("severity") or "").upper()
        if sev == "CRITICAL":
            return "critical"
        if sev == "HIGH":
            return "high"
        if sev in {"MODERATE", "MEDIUM"}:
            return "medium"
        if sev == "LOW":
            return "info"
    # Fallback: check severity list for simple numeric score
    sev_list = vuln.get("severity")
    if isinstance(sev_list, list):
        for item in sev_list:
            if not isinstance(item, dict):
                continue
            score = item.get("score")
            if isinstance(score, str):
                num_match = re.match(r"^(\d+(?:\.\d+)?)$", score.strip())
                if num_match:
                    val = float(num_match.group(1))
                    if val >= 9.0:
                        return "critical"
                    if val >= 7.0:
                        return "high"
                    if val >= 4.0:
                        return "medium"
                    return "info"
    return "medium"


def _extract_fixed_version(vuln: dict[str, object], ecosystem: str, package_name: str) -> str:
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return ""
    norm_target = _normalize_pypi_name(package_name) if ecosystem == "PyPI" else package_name.lower()
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package")
        if not isinstance(pkg, dict):
            continue
        pkg_eco = str(pkg.get("ecosystem") or "")
        pkg_name = str(pkg.get("name") or "")
        norm_pkg = _normalize_pypi_name(pkg_name) if pkg_eco == "PyPI" else pkg_name.lower()
        if pkg_eco != ecosystem or norm_pkg != norm_target:
            continue
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            for ev in events:
                if isinstance(ev, dict) and isinstance(ev.get("fixed"), str):
                    return ev["fixed"]
    return ""


def query_osv_batch(
    dependencies: list[DependencyEntry],
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    post_json: Callable[[str, dict[str, object], int], dict[str, object]] = _http_post_json,
    get_json: Callable[[str, int], dict[str, object]] = _http_get_json,
) -> tuple[list[DependencyFinding], AuditStatus, str]:
    """Queries OSV.dev querybatch for deduplicated dependencies."""
    if not dependencies:
        return [], "ok", ""

    # Group manifests per unique (ecosystem, name, version)
    grouped: dict[tuple[str, str, str], list[str]] = {}
    for dep in dependencies:
        key = (dep.ecosystem, dep.name, dep.version)
        manifests = grouped.setdefault(key, [])
        if dep.manifest not in manifests:
            manifests.append(dep.manifest)

    keys = sorted(grouped.keys())
    raw_hits: list[tuple[tuple[str, str, str], str]] = []
    vuln_ids_to_fetch: list[str] = []
    seen_vuln_ids: set[str] = set()

    for start in range(0, len(keys), MAX_BATCH_SIZE):
        chunk = keys[start : start + MAX_BATCH_SIZE]
        payload = {
            "queries": [
                {"package": {"name": name, "ecosystem": eco}, "version": ver}
                for eco, name, ver in chunk
            ]
        }
        try:
            response = post_json(OSV_QUERYBATCH_URL, payload, timeout)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as error:
            return [], "unknown", f"OSV.dev API unreachable: {error}"

        results = response.get("results", [])
        if not isinstance(results, list):
            return [], "unknown", "OSV.dev API returned an unexpected response format."
        for key, res in zip(chunk, results):
            if not isinstance(res, dict):
                continue
            vulns = res.get("vulns")
            if not isinstance(vulns, list):
                continue
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                vid = v.get("id")
                if isinstance(vid, str) and vid:
                    raw_hits.append((key, vid))
                    if vid not in seen_vuln_ids and len(vuln_ids_to_fetch) < MAX_DETAIL_FETCHES:
                        seen_vuln_ids.add(vid)
                        vuln_ids_to_fetch.append(vid)

    # Fetch detail records for richer severity/summary/fixed version (best-effort)
    details: dict[str, dict[str, object]] = {}
    for vid in vuln_ids_to_fetch:
        url = OSV_VULN_URL_TEMPLATE.format(vuln_id=vid)
        try:
            details[vid] = get_json(url, timeout)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
            continue

    findings: list[DependencyFinding] = []
    for (eco, name, ver), vid in raw_hits:
        vuln_data = details.get(vid, {})
        severity = _extract_severity(vuln_data) if vuln_data else "medium"
        fixed_ver = _extract_fixed_version(vuln_data, eco, name) if vuln_data else ""
        summary_text = str(vuln_data.get("summary") or "").strip() if vuln_data else ""
        fix_de = f" · Fix: {fixed_ver}" if fixed_ver else ""
        fix_en = f" · Fix: {fixed_ver}" if fixed_ver else ""
        sum_de = f" — {summary_text}" if summary_text else ""
        sum_en = f" — {summary_text}" if summary_text else ""

        findings.append(
            {
                "id": f"{eco}:{name}@{ver}:{vid}",
                "vuln_id": vid,
                "ecosystem": eco,
                "package": name,
                "version": ver,
                "severity": severity,
                "fixed_version": fixed_ver,
                "summary": summary_text,
                "manifests": grouped[(eco, name, ver)],
                "detail_de": f"{vid} in {name}=={ver} ({eco}){fix_de}{sum_de}",
                "detail_en": f"{vid} in {name}=={ver} ({eco}){fix_en}{sum_en}",
            }
        )

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings.sort(key=lambda f: (severity_rank[f["severity"]], f["package"], f["vuln_id"]))
    return findings, "needs_attention" if findings else "ok", ""


# ---------------------------------------------------------------------------
# High-Level Audit Entry Point
# ---------------------------------------------------------------------------


def run_dependency_audit(
    folders: list[Path],
    *,
    offline: bool = False,
    ignore_dirs: set[str] | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    post_json: Callable[[str, dict[str, object], int], dict[str, object]] = _http_post_json,
    get_json: Callable[[str, int], dict[str, object]] = _http_get_json,
) -> DependencyReport:
    """Scans watched folders for manifests and optionally queries OSV.dev for CVEs."""
    manifests = discover_manifests(folders, ignore_dirs=ignore_dirs)
    all_entries: list[DependencyEntry] = []
    unpinned_total = 0
    read_errors: list[str] = []

    for manifest in manifests:
        try:
            entries, unpinned = parse_manifest(manifest)
            all_entries.extend(entries)
            unpinned_total += unpinned
        except OSError as error:
            read_errors.append(f"{manifest.name}: {error}")

    unique_count = len({(d.ecosystem, d.name, d.version) for d in all_entries})
    note_parts: list[str] = []
    if read_errors:
        note_parts.append("Unreadable: " + ", ".join(read_errors[:3]))

    if offline:
        findings: list[DependencyFinding] = []
        status: AuditStatus = "ok"
        note_parts.append("Offline mode: manifests parsed, OSV.dev query skipped.")
    else:
        findings, status, api_note = query_osv_batch(
            all_entries,
            timeout=timeout,
            post_json=post_json,
            get_json=get_json,
        )
        if api_note:
            note_parts.append(api_note)

    summary: dict[FindingSeverity, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "info": 0,
    }
    for f in findings:
        summary[f["severity"]] += 1

    return {
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": "offline" if offline else "OSV.dev",
        "status": status,
        "read_only": True,
        "offline": offline,
        "manifests_scanned": [str(m) for m in manifests],
        "dependencies_checked": unique_count,
        "unpinned_count": unpinned_total,
        "findings": findings,
        "summary": summary,
        "note": " ".join(note_parts),
    }


def dependency_audit_exit_code(report: DependencyReport) -> int:
    """Matches Watchman exit code convention: 0=ok, 1=findings, 2=unknown."""
    if report["status"] == "needs_attention":
        return 1
    if report["status"] == "unknown":
        return 2
    return 0
