"""Pre-filled 24h EU CRA Article 14 ENISA Single Reporting Platform (SRP) bundle generator."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from .models import EuvdMatch, LintReport


def generate_srp_bundle(
    report: LintReport,
    *,
    manufacturer_name: str = "Manufacturer (Pending Entry)",
    product_name: str = "Digital Product (Pending Entry)",
    product_version: str = "1.0.0",
    contact_email: str = "security@example.com",
    member_states: list[str] | None = None,
    detected_at: str | None = None,
) -> dict[str, Any]:
    """Build a pre-filled 24h EU CRA Art. 14(2)(a) Early Warning ENISA SRP bundle."""
    now = (
        datetime.fromisoformat(detected_at.replace("Z", "+00:00"))
        if detected_at
        else datetime.now(UTC)
    )
    deadline_24h = (now + timedelta(hours=24)).isoformat()
    deadline_72h = (now + timedelta(hours=72)).isoformat()
    deadline_14d = (now + timedelta(days=14)).isoformat()

    exploited_matches: list[EuvdMatch] = [m for m in report.euvd_matches if m.exploited]
    affected_statements = [s for s in report.vex_statements if s.status == "affected"]

    report_digest = hashlib.sha256(
        json.dumps(report.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "schema": "eu-cra-art14-enisa-srp-early-warning/1.0",
        "regulation": "Regulation (EU) 2024/2847 (Cyber Resilience Act), Article 14(2)(a)",
        "portal_note": "ENISA SRP (effective Sept 2026) has no public submission API; upload/copy fields into SRP.",
        "deadlines": {
            "awareness_timestamp": now.isoformat(),
            "early_warning_24h": deadline_24h,
            "vulnerability_notification_72h": deadline_72h,
            "final_report_14d": deadline_14d,
        },
        "manufacturer": {
            "legal_name": manufacturer_name,
            "security_contact_email": contact_email,
        },
        "product": {
            "name": product_name,
            "version": product_version,
            "sbom_format": report.sbom_format,
            "sbom_components_count": len(report.sbom_components),
            "affected_member_states": member_states or ["EU-WIDE"],
        },
        "actively_exploited_vulnerabilities": [m.to_dict() for m in exploited_matches],
        "affected_vex_statements": [s.to_dict() for s in affected_statements],
        "lint_gate_status": {
            "valid": report.valid,
            "errors": report.summary.get("errors", 0),
            "warnings": report.summary.get("warnings", 0),
            "orphaned_purls": report.orphaned_purls,
            "attestation_sha256": report_digest,
        },
    }


def render_srp_markdown(bundle: dict[str, Any]) -> str:
    """Render a human-readable Markdown summary for ENISA SRP portal copy/paste."""
    deadlines = bundle["deadlines"]
    mfr = bundle["manufacturer"]
    prod = bundle["product"]
    exploited = bundle["actively_exploited_vulnerabilities"]
    gate = bundle["lint_gate_status"]

    lines = [
        "# EU CRA Article 14 — 24h Early Warning ENISA SRP Pre-Filled Bundle",
        "",
        f"- **Regulation:** {bundle['regulation']}",
        f"- **Portal Note:** {bundle['portal_note']}",
        f"- **Manufacturer:** {mfr['legal_name']} (`{mfr['security_contact_email']}`)",
        f"- **Product:** {prod['name']} `v{prod['version']}` "
        f"({prod['sbom_format']}, {prod['sbom_components_count']} components)",
        f"- **Member States:** {', '.join(prod['affected_member_states'])}",
        "",
        "## Statutory Deadlines",
        f"- **Awareness Timestamp:** `{deadlines['awareness_timestamp']}`",
        f"- **24h Early Warning Deadline:** `{deadlines['early_warning_24h']}`",
        f"- **72h Notification Deadline:** `{deadlines['vulnerability_notification_72h']}`",
        f"- **14d Final Report Deadline:** `{deadlines['final_report_14d']}`",
        "",
        "## Actively Exploited Vulnerabilities (ENISA EUVD)",
    ]

    if not exploited:
        lines.append("- None matched in current snapshot.")
    else:
        for item in exploited:
            lines.append(
                f"- **{item['euvd_id']}** ({item.get('cve_id') or 'no-CVE'}) — "
                f"PURL: `{item.get('matched_purl') or 'N/A'}` | "
                f"VEX Status: `{item.get('vex_status') or 'MISSING'}` | "
                f"Reason: `{item['match_reason']}`"
            )

    lines.extend(
        [
            "",
            "## Linter Attestation",
            f"- **Gate Valid:** `{gate['valid']}` (Errors: {gate['errors']}, Warnings: {gate['warnings']})",
            f"- **Attestation SHA-256:** `{gate['attestation_sha256']}`",
        ]
    )
    return "\n".join(lines) + "\n"
