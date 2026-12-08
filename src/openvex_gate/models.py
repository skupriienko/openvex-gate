"""Data models and canonical EU CRA / CSAF 2.0 / OpenVEX v0.2.0 constants."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["error", "warning", "note"]

OPENVEX_STATUSES: frozenset[str] = frozenset(
    {"not_affected", "affected", "fixed", "under_investigation"}
)

OPENVEX_JUSTIFICATIONS: frozenset[str] = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)

CSAF_TLP_LABELS: frozenset[str] = frozenset({"WHITE", "GREEN", "AMBER", "RED", "CLEAR"})

CSAF_EXCLUSIVE_STATUS_GROUPS: tuple[tuple[str, str], ...] = (
    ("known_affected", "known_not_affected"),
    ("known_affected", "fixed"),
    ("known_not_affected", "fixed"),
    ("under_investigation", "fixed"),
    ("under_investigation", "known_not_affected"),
)


@dataclass(frozen=True, slots=True)
class SbomComponent:
    """Extracted SBOM software component with normalized PURL."""

    name: str
    version: str | None
    purl: str | None
    canonical_purl: str | None
    bom_ref: str | None = None
    sbom_format: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        """Serialize component to a JSON-compatible dict."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class VexStatement:
    """Normalized vulnerability status statement from OpenVEX or CSAF 2.0."""

    vulnerability_id: str
    status: str
    products: tuple[str, ...]
    justification: str | None = None
    action_statement: str | None = None
    impact_statement: str | None = None
    source_format: str = "openvex"

    def to_dict(self) -> dict[str, Any]:
        """Serialize statement to a JSON-compatible dict."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class EuvdEntry:
    """ENISA EUVD vulnerability record."""

    euvd_id: str
    cve_id: str | None = None
    exploited: bool = False
    affected_purls: tuple[str, ...] = ()
    affected_ranges: dict[str, str] = field(default_factory=dict)
    severity: str = "HIGH"
    cvss_score: float | None = None
    description: str = ""
    published: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize EUVD entry to a JSON-compatible dict."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class EuvdMatch:
    """Matched actively exploited or relevant EUVD vulnerability."""

    euvd_id: str
    cve_id: str | None
    exploited: bool
    matched_purl: str | None
    matched_version: str | None
    match_reason: str
    vex_status: str | None = None
    severity: str = "HIGH"
    cvss_score: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize match to a JSON-compatible dict."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Finding:
    """Deterministic validation finding."""

    rule_id: str
    severity: Severity
    message: str
    artifact: str
    pointer: str = "$"
    purl: str | None = None
    cve_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dict."""
        return asdict(self)


@dataclass(slots=True)
class LintReport:
    """Aggregated cross-linter report across SBOM, CSAF 2.0, OpenVEX, and EUVD."""

    valid: bool
    findings: list[Finding]
    sbom_format: str | None
    sbom_components: list[SbomComponent]
    vex_statements: list[VexStatement]
    orphaned_purls: list[str]
    euvd_matches: list[EuvdMatch]
    summary: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Serialize full report to a JSON-compatible dict."""
        return {
            "valid": self.valid,
            "sbom_format": self.sbom_format,
            "summary": self.summary,
            "orphaned_purls": self.orphaned_purls,
            "findings": [f.to_dict() for f in self.findings],
            "euvd_matches": [m.to_dict() for m in self.euvd_matches],
            "sbom_components_count": len(self.sbom_components),
            "vex_statements_count": len(self.vex_statements),
        }
