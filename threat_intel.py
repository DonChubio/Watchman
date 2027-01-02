#!/usr/bin/env python3
"""
Watchman Threat-Intel Enricher (stdlib-only, cross-platform).
-------------------------------------------------------------
Enriches indicators of compromise (public IPs, domains, SHA-256 hashes)
extracted from Watchman events/baselines or passed explicitly via CLI.

Supported providers (zero mandatory API keys):
- Local offline IOC blocklist (--ioc-file): plain text or JSON list.
- AbuseIPDB v2 (env var ABUSEIPDB_API_KEY): public IP reputation check.
- VirusTotal v3 (env var VT_API_KEY): IP, domain, and SHA-256 hash lookup.

Privacy: Private/loopback/link-local/reserved IPs are skipped before any
external API call. API keys are read from environment variables only and
are never printed, logged, or persisted.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Literal, TypedDict

IndicatorType = Literal["ip", "domain", "sha256"]
Verdict = Literal["malicious", "suspicious", "clean", "unknown"]
AuditStatus = Literal["ok", "needs_attention", "unknown"]

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
VT_BASE_URL = "https://www.virustotal.com/api/v3"
DEFAULT_TIMEOUT_SECONDS = 15
DEFAULT_CACHE_TTL_SECONDS = 86_400  # 24 hours
DEFAULT_ABUSE_SCORE_HIGH = 50
DEFAULT_ABUSE_SCORE_SUSPICIOUS = 20
MAX_INDICATORS_PER_RUN = 50

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


@dataclass(frozen=True)
class Indicator:
    kind: IndicatorType
    value: str
    origin: str


class IntelFinding(TypedDict):
    id: str
    indicator_type: IndicatorType
    value: str
    verdict: Verdict
    score: int
    providers: list[str]
    origin: str
    detail_de: str
    detail_en: str
    cached: bool


class ThreatIntelReport(TypedDict):
    checked_at: str
    status: AuditStatus
    read_only: bool
    providers_active: list[str]
    indicators_checked: int
    skipped_private_ips: int
    cache_hits: int
    findings: list[IntelFinding]
    results: list[IntelFinding]
    summary: dict[Verdict, int]
    note: str


# ---------------------------------------------------------------------------
# Indicator Validation & Extraction
# ---------------------------------------------------------------------------


def is_public_ip(raw_ip: str) -> bool:
    """Returns True only for globally routable public IP addresses."""
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False
    return bool(addr.is_global)


def classify_indicator(raw: str) -> tuple[IndicatorType, str] | None:
    """Classifies a raw string as ip, sha256, or domain (lowercased/normalized)."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        addr = ipaddress.ip_address(cleaned)
        return ("ip", str(addr))
    except ValueError:
        pass
    if _SHA256_RE.match(cleaned):
        return ("sha256", cleaned.lower())
    domain = cleaned.lower().rstrip(".")
    if _DOMAIN_RE.match(domain):
        return ("domain", domain)
    return None


def extract_ips_from_events(events: list[dict[str, object]]) -> list[Indicator]:
    """Extracts unique public IPv4 addresses referenced in Watchman event messages."""
    found: list[Indicator] = []
    seen: set[str] = set()
    for ev in events:
        msg = str(ev.get("message") or "")
        kind = str(ev.get("kind") or "event")
        for ip_str in _IPV4_RE.findall(msg):
            if ip_str in seen:
                continue
            try:
                addr = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if not addr.is_global:
                continue
            seen.add(ip_str)
            found.append(Indicator(kind="ip", value=str(addr), origin=f"event:{kind}"))
    return found


def load_local_ioc_file(path: Path) -> tuple[set[tuple[IndicatorType, str]], str]:
    """
    Loads a local IOC blocklist (plain text one entry per line with `#` comments,
    or a JSON array/dict with `ips`/`domains`/`hashes`).
    """
    resolved = path.expanduser()
    if not resolved.exists() or not resolved.is_file():
        return set(), f"IOC file not found: {resolved}"
    try:
        content = resolved.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        return set(), f"Could not read IOC file: {error}"

    iocs: set[tuple[IndicatorType, str]] = set()
    stripped = content.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            data = json.loads(content)
            candidates: list[str] = []
            if isinstance(data, list):
                candidates = [str(item) for item in data if isinstance(item, str)]
            elif isinstance(data, dict):
                for key in ("ips", "domains", "hashes", "iocs", "indicators"):
                    vals = data.get(key)
                    if isinstance(vals, list):
                        candidates.extend(str(item) for item in vals if isinstance(item, str))
            for item in candidates:
                classified = classify_indicator(item)
                if classified is not None:
                    iocs.add(classified)
            return iocs, ""
        except json.JSONDecodeError:
            pass

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        classified = classify_indicator(line)
        if classified is not None:
            iocs.add(classified)
    return iocs, ""


# ---------------------------------------------------------------------------
# Provider HTTP Clients (API Keys via Env Only)
# ---------------------------------------------------------------------------


def _http_get_json(url: str, headers: dict[str, str], timeout: int) -> dict[str, object]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Watchman-Threat-Intel/1.0", **headers},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _check_abuseipdb(
    ip_value: str,
    api_key: str,
    *,
    timeout: int,
    get_json: Callable[[str, dict[str, str], int], dict[str, object]],
) -> tuple[Verdict, int, str]:
    qs = urllib.parse.urlencode({"ipAddress": ip_value, "maxAgeInDays": "90"})
    url = f"{ABUSEIPDB_CHECK_URL}?{qs}"
    data = get_json(url, {"Key": api_key, "Accept": "application/json"}, timeout)
    payload = data.get("data")
    if not isinstance(payload, dict):
        return "unknown", 0, "unexpected response"
    score = int(payload.get("abuseConfidenceScore") or 0)
    reports = int(payload.get("totalReports") or 0)
    if score >= DEFAULT_ABUSE_SCORE_HIGH:
        verdict: Verdict = "malicious"
    elif score >= DEFAULT_ABUSE_SCORE_SUSPICIOUS:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return verdict, score, f"AbuseIPDB score={score}% ({reports} reports)"


def _check_virustotal(
    indicator: Indicator,
    api_key: str,
    *,
    timeout: int,
    get_json: Callable[[str, dict[str, str], int], dict[str, object]],
) -> tuple[Verdict, int, str]:
    segment = {
        "ip": "ip_addresses",
        "domain": "domains",
        "sha256": "files",
    }[indicator.kind]
    encoded = urllib.parse.quote(indicator.value, safe="")
    url = f"{VT_BASE_URL}/{segment}/{encoded}"
    data = get_json(url, {"x-apikey": api_key, "Accept": "application/json"}, timeout)
    attrs = (data.get("data") or {}).get("attributes") if isinstance(data.get("data"), dict) else None
    stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
    if not isinstance(stats, dict):
        return "unknown", 0, "unexpected response"
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    total = max(1, malicious + suspicious + harmless + int(stats.get("undetected") or 0))
    score = min(100, int(round(((malicious * 100) + (suspicious * 50)) / total)))
    if malicious >= 2:
        verdict: Verdict = "malicious"
    elif malicious == 1 or suspicious >= 2:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return verdict, score, f"VirusTotal {malicious} mal / {suspicious} susp"


def _combine_verdicts(verdicts: list[Verdict]) -> Verdict:
    rank = {"malicious": 3, "suspicious": 2, "clean": 1, "unknown": 0}
    if not verdicts:
        return "unknown"
    return max(verdicts, key=lambda v: rank[v])


# ---------------------------------------------------------------------------
# High-Level Enrichment Runner
# ---------------------------------------------------------------------------


def run_threat_intel_audit(
    indicators: list[Indicator],
    *,
    ioc_file: Path | None = None,
    abuseipdb_api_key: str | None = None,
    virustotal_api_key: str | None = None,
    cache_lookup: Callable[[str, str], dict[str, object] | None] | None = None,
    cache_store: Callable[[str, str, str, int, str, str], None] | None = None,
    use_cache: bool = True,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    get_json: Callable[[str, dict[str, str], int], dict[str, object]] = _http_get_json,
) -> ThreatIntelReport:
    """Enriches indicators against local IOC list, AbuseIPDB, and/or VirusTotal."""
    abuse_key = (
        abuseipdb_api_key
        if abuseipdb_api_key is not None
        else os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    )
    vt_key = (
        virustotal_api_key
        if virustotal_api_key is not None
        else os.environ.get("VT_API_KEY", "").strip()
    )

    local_iocs: set[tuple[IndicatorType, str]] = set()
    notes: list[str] = []
    providers_active: list[str] = []

    if ioc_file is not None:
        local_iocs, ioc_err = load_local_ioc_file(ioc_file)
        if ioc_err:
            notes.append(ioc_err)
        else:
            providers_active.append("local-ioc")
    if abuse_key:
        providers_active.append("AbuseIPDB")
    if vt_key:
        providers_active.append("VirusTotal")

    # Deduplicate indicators and skip private IPs before any lookup
    deduped: list[Indicator] = []
    seen_keys: set[tuple[IndicatorType, str]] = set()
    skipped_private = 0
    for ind in indicators:
        classified = classify_indicator(ind.value)
        if classified is None:
            continue
        kind, norm_val = classified
        if kind == "ip" and not is_public_ip(norm_val):
            # Still allow explicit local IOC matching on private IPs if present in local blocklist
            if (kind, norm_val) not in local_iocs:
                skipped_private += 1
                continue
        if (kind, norm_val) in seen_keys:
            continue
        seen_keys.add((kind, norm_val))
        deduped.append(Indicator(kind=kind, value=norm_val, origin=ind.origin))
        if len(deduped) >= MAX_INDICATORS_PER_RUN:
            notes.append(f"Capped at {MAX_INDICATORS_PER_RUN} indicators.")
            break

    if not providers_active:
        notes.append(
            "No threat-intel provider configured. Set ABUSEIPDB_API_KEY / VT_API_KEY or pass --ioc-file PATH."
        )
        return {
            "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "status": "unknown",
            "read_only": True,
            "providers_active": [],
            "indicators_checked": 0,
            "skipped_private_ips": skipped_private,
            "cache_hits": 0,
            "findings": [],
            "results": [],
            "summary": {"malicious": 0, "suspicious": 0, "clean": 0, "unknown": 0},
            "note": " ".join(notes),
        }

    results: list[IntelFinding] = []
    cache_hits = 0
    api_errors = 0

    for ind in deduped:
        # Check cache first for external API lookups (skip cache if local IOC matches directly)
        local_match = (ind.kind, ind.value) in local_iocs
        if not local_match and use_cache and cache_lookup is not None:
            cached = cache_lookup(ind.kind, ind.value)
            if cached is not None:
                cache_hits += 1
                c_verdict = str(cached.get("verdict") or "unknown")
                if c_verdict not in {"malicious", "suspicious", "clean", "unknown"}:
                    c_verdict = "unknown"
                c_score = int(cached.get("score") or 0)
                c_provider = str(cached.get("provider") or "cache")
                c_detail = str(cached.get("detail") or "")
                results.append(
                    {
                        "id": f"ti:{ind.kind}:{ind.value}",
                        "indicator_type": ind.kind,
                        "value": ind.value,
                        "verdict": c_verdict,  # type: ignore[typeddict-item]
                        "score": c_score,
                        "providers": [c_provider],
                        "origin": ind.origin,
                        "detail_de": f"{ind.value} ({ind.kind}) → {c_verdict.upper()} [{c_detail}] (Cache)",
                        "detail_en": f"{ind.value} ({ind.kind}) → {c_verdict.upper()} [{c_detail}] (cached)",
                        "cached": True,
                    }
                )
                continue

        verdicts: list[Verdict] = []
        scores: list[int] = []
        hit_providers: list[str] = []
        detail_parts: list[str] = []

        if local_match:
            verdicts.append("malicious")
            scores.append(100)
            hit_providers.append("local-ioc")
            detail_parts.append("matched local IOC blocklist")
        elif "local-ioc" in providers_active and not (abuse_key or vt_key):
            verdicts.append("clean")
            scores.append(0)
            hit_providers.append("local-ioc")
            detail_parts.append("not in local IOC blocklist")

        if abuse_key and ind.kind == "ip" and is_public_ip(ind.value):
            try:
                v, s, d = _check_abuseipdb(ind.value, abuse_key, timeout=timeout, get_json=get_json)
                verdicts.append(v)
                scores.append(s)
                hit_providers.append("AbuseIPDB")
                detail_parts.append(d)
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as error:
                api_errors += 1
                notes.append(f"AbuseIPDB error ({ind.value}): {error}")

        if vt_key:
            if ind.kind != "ip" or is_public_ip(ind.value):
                try:
                    v, s, d = _check_virustotal(ind, vt_key, timeout=timeout, get_json=get_json)
                    verdicts.append(v)
                    scores.append(s)
                    hit_providers.append("VirusTotal")
                    detail_parts.append(d)
                except urllib.error.HTTPError as http_err:
                    if http_err.code == 404:
                        verdicts.append("unknown")
                        scores.append(0)
                        hit_providers.append("VirusTotal")
                        detail_parts.append("VirusTotal: not seen")
                    else:
                        api_errors += 1
                        notes.append(f"VirusTotal HTTP {http_err.code} ({ind.value})")
                except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as error:
                    api_errors += 1
                    notes.append(f"VirusTotal error ({ind.value}): {error}")

        final_verdict = _combine_verdicts(verdicts)
        final_score = max(scores) if scores else 0
        detail_str = "; ".join(detail_parts) if detail_parts else "no provider matched indicator type"
        provider_label = ", ".join(hit_providers) if hit_providers else "none"

        if (
            cache_store is not None
            and not local_match
            and hit_providers
            and final_verdict != "unknown"
            and any(p in {"AbuseIPDB", "VirusTotal"} for p in hit_providers)
        ):
            cache_store(ind.kind, ind.value, final_verdict, final_score, provider_label, detail_str)

        results.append(
            {
                "id": f"ti:{ind.kind}:{ind.value}",
                "indicator_type": ind.kind,
                "value": ind.value,
                "verdict": final_verdict,
                "score": final_score,
                "providers": hit_providers,
                "origin": ind.origin,
                "detail_de": f"{ind.value} ({ind.kind}) → {final_verdict.upper()} [{detail_str}]",
                "detail_en": f"{ind.value} ({ind.kind}) → {final_verdict.upper()} [{detail_str}]",
                "cached": False,
            }
        )

    verdict_rank = {"malicious": 0, "suspicious": 1, "unknown": 2, "clean": 3}
    results.sort(key=lambda r: (verdict_rank[r["verdict"]], -r["score"], r["value"]))
    findings = [r for r in results if r["verdict"] in {"malicious", "suspicious"}]

    summary: dict[Verdict, int] = {"malicious": 0, "suspicious": 0, "clean": 0, "unknown": 0}
    for r in results:
        summary[r["verdict"]] += 1

    if findings:
        status: AuditStatus = "needs_attention"
    elif api_errors > 0 and not results:
        status = "unknown"
    elif api_errors > 0 and summary["clean"] == 0:
        status = "unknown"
    else:
        status = "ok"

    return {
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": status,
        "read_only": True,
        "providers_active": providers_active,
        "indicators_checked": len(results),
        "skipped_private_ips": skipped_private,
        "cache_hits": cache_hits,
        "findings": findings,
        "results": results,
        "summary": summary,
        "note": " ".join(notes[:5]),
    }


def threat_intel_exit_code(report: ThreatIntelReport) -> int:
    """Matches Watchman exit code convention: 0=ok, 1=findings, 2=unknown."""
    if report["status"] == "needs_attention":
        return 1
    if report["status"] == "unknown":
        return 2
    return 0
