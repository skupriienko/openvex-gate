"""ENISA EUVD (euvd.enisa.europa.eu) offline snapshot and bounded HTTPS matcher."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .models import EuvdEntry, EuvdMatch, SbomComponent, VexStatement
from .rust_core import parse_purl, semver_matches

EUVD_BASE_URL = "https://euvd.enisa.europa.eu/api/"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 cra-csaf-openvex-linter/1.0.0"
)


def parse_euvd_records(raw_data: Any) -> list[EuvdEntry]:
    """Normalize an offline EUVD JSON snapshot or API response into `EuvdEntry` items."""
    if isinstance(raw_data, dict):
        items = raw_data.get("items") or raw_data.get("vulnerabilities") or raw_data.get("data") or []
    elif isinstance(raw_data, list):
        items = raw_data
    else:
        raise ValueError("EUVD snapshot must be a JSON object or list")

    entries: list[EuvdEntry] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        euvd_id = str(item.get("euvd_id") or item.get("id") or "").strip()
        if not euvd_id:
            continue
        cve_raw = item.get("cve_id") or item.get("cve")
        if not cve_raw and isinstance(item.get("aliases"), list):
            for alias in item["aliases"]:
                if isinstance(alias, str) and alias.upper().startswith("CVE-"):
                    cve_raw = alias.upper()
                    break
        cve_id = str(cve_raw).strip().upper() if cve_raw else None
        exploited = bool(
            item.get("exploited")
            or item.get("actively_exploited")
            or item.get("exploited_in_wild")
            or False
        )
        raw_purls = item.get("affected_purls") or item.get("purls") or []
        affected_purls: list[str] = []
        for p in raw_purls:
            if isinstance(p, str) and p.strip():
                try:
                    affected_purls.append(parse_purl(p).canonical)
                except ValueError:
                    affected_purls.append(p.strip())

        raw_ranges = item.get("affected_ranges") or {}
        affected_ranges: dict[str, str] = {}
        if isinstance(raw_ranges, dict):
            for k, v in raw_ranges.items():
                if isinstance(k, str) and isinstance(v, str):
                    try:
                        key_norm = parse_purl(k).canonical.split("@", 1)[0]
                    except ValueError:
                        key_norm = k.strip()
                    affected_ranges[key_norm] = v.strip()

        cvss_raw = item.get("cvss_score") or item.get("baseScore")
        cvss_score = float(cvss_raw) if isinstance(cvss_raw, (int, float)) else None

        entries.append(
            EuvdEntry(
                euvd_id=euvd_id,
                cve_id=cve_id,
                exploited=exploited,
                affected_purls=tuple(affected_purls),
                affected_ranges=affected_ranges,
                severity=str(item.get("severity") or "HIGH").upper(),
                cvss_score=cvss_score,
                description=str(item.get("description") or ""),
                published=str(item.get("published") or item.get("datePublished") or ""),
            )
        )
    return entries


def load_euvd_snapshot(path: Path) -> list[EuvdEntry]:
    """Load and parse a deterministic offline ENISA EUVD JSON snapshot."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return parse_euvd_records(data)


def fetch_euvd_live(
    *,
    cve_id: str | None = None,
    euvd_id: str | None = None,
    exploited_only: bool = True,
    timeout: float = 20.0,
) -> list[EuvdEntry]:
    """Query the ENISA EUVD HTTPS API (`euvd.enisa.europa.eu`) with bounded timeout."""
    if euvd_id:
        endpoint = f"{EUVD_BASE_URL}enisaid?id={urllib.parse.quote(euvd_id.strip())}"
    elif cve_id:
        endpoint = f"{EUVD_BASE_URL}vulnerabilities?text={urllib.parse.quote(cve_id.strip())}"
    elif exploited_only:
        endpoint = f"{EUVD_BASE_URL}exploitedvulnerabilities"
    else:
        endpoint = f"{EUVD_BASE_URL}lastvulnerabilities"

    parsed_url = urllib.parse.urlparse(endpoint)
    if parsed_url.scheme != "https" or parsed_url.netloc != "euvd.enisa.europa.eu":
        raise ValueError(f"Blocked non-ENISA HTTPS URL: {endpoint}")

    req = urllib.request.Request(  # noqa: S310
        endpoint,
        headers={
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
        body = resp.read().decode("utf-8")
    payload = json.loads(body)
    if isinstance(payload, dict) and "id" in payload and "items" not in payload:
        payload = [payload]
    return parse_euvd_records(payload)


def match_euvd(
    components: list[SbomComponent],
    vex_statements: list[VexStatement],
    entries: list[EuvdEntry],
) -> list[EuvdMatch]:
    """Match SBOM components & VEX statements against ENISA EUVD vulnerability entries."""
    vex_by_cve: dict[str, str] = {}
    for stmt in vex_statements:
        vid = stmt.vulnerability_id.strip().upper()
        if vid:
            vex_by_cve[vid] = stmt.status

    matches: list[EuvdMatch] = []
    seen_keys: set[tuple[str, str | None]] = set()

    for entry in entries:
        cve_upper = entry.cve_id.upper() if entry.cve_id else None
        vex_status = vex_by_cve.get(cve_upper) if cve_upper else vex_by_cve.get(entry.euvd_id.upper())

        matched_any_component = False
        for comp in components:
            if not comp.canonical_purl:
                continue
            comp_base = comp.canonical_purl.split("@", 1)[0]

            if comp.canonical_purl in entry.affected_purls or comp_base in entry.affected_purls:
                key = (entry.euvd_id, comp.canonical_purl)
                if key not in seen_keys:
                    seen_keys.add(key)
                    matched_any_component = True
                    matches.append(
                        EuvdMatch(
                            euvd_id=entry.euvd_id,
                            cve_id=entry.cve_id,
                            exploited=entry.exploited,
                            matched_purl=comp.canonical_purl,
                            matched_version=comp.version,
                            match_reason="exact_purl_match",
                            vex_status=vex_status,
                            severity=entry.severity,
                            cvss_score=entry.cvss_score,
                        )
                    )
                continue

            if comp_base in entry.affected_ranges and comp.version:
                range_expr = entry.affected_ranges[comp_base]
                try:
                    if semver_matches(comp.version, range_expr):
                        key = (entry.euvd_id, comp.canonical_purl)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            matched_any_component = True
                            matches.append(
                                EuvdMatch(
                                    euvd_id=entry.euvd_id,
                                    cve_id=entry.cve_id,
                                    exploited=entry.exploited,
                                    matched_purl=comp.canonical_purl,
                                    matched_version=comp.version,
                                    match_reason=f"semver_range_match:{range_expr}",
                                    vex_status=vex_status,
                                    severity=entry.severity,
                                    cvss_score=entry.cvss_score,
                                )
                            )
                except ValueError:
                    pass

        if not matched_any_component and vex_status is not None:
            vex_key: tuple[str, str | None] = (entry.euvd_id, None)
            if vex_key not in seen_keys:
                seen_keys.add(vex_key)
                matches.append(
                    EuvdMatch(
                        euvd_id=entry.euvd_id,
                        cve_id=entry.cve_id,
                        exploited=entry.exploited,
                        matched_purl=None,
                        matched_version=None,
                        match_reason="vex_cve_reference",
                        vex_status=vex_status,
                        severity=entry.severity,
                        cvss_score=entry.cvss_score,
                    )
                )

    return matches
