"""Example 02: Full EU CRA pipeline — EUVD matching, 24h ENISA SRP bundle, and SARIF 2.1.0."""

from __future__ import annotations

from cra_csaf_openvex_linter import (
    cross_check_artifacts,
    export_sarif,
    extract_sbom_components,
    generate_srp_bundle,
    match_euvd,
    parse_euvd_records,
    render_srp_markdown,
)


def main() -> None:
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "SPDXID": "SPDXRef-libcurl",
                "name": "curl",
                "versionInfo": "8.5.0",
                "externalRefs": [
                    {"referenceType": "purl", "referenceLocator": "pkg:generic/curl@8.5.0"}
                ],
            }
        ],
    }
    openvex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.eu/vex/real-world-02",
        "author": "EU IoT PSIRT",
        "timestamp": "2026-12-07T10:30:00Z",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-4401"},
                "products": [{"@id": "pkg:generic/curl@8.5.0"}],
                "status": "affected",
                "action_statement": "Upgrade curl to 8.9.1 and ship OTA firmware patch within 24h.",
            }
        ],
    }
    euvd_snapshot = parse_euvd_records(
        [
            {
                "euvd_id": "EUVD-2026-0441",
                "cve_id": "CVE-2026-4401",
                "exploited": True,
                "affected_ranges": {"pkg:generic/curl": ">=8.0.0 <8.9.0"},
                "severity": "CRITICAL",
                "cvss_score": 9.1,
            }
        ]
    )

    _, components, _ = extract_sbom_components(sbom)
    vex_only = cross_check_artifacts(None, openvex_doc=openvex)
    matches = match_euvd(components, vex_only.vex_statements, euvd_snapshot)
    report = cross_check_artifacts(sbom, openvex_doc=openvex, euvd_matches=matches)

    srp_bundle = generate_srp_bundle(
        report,
        manufacturer_name="EuroEdge Devices GmbH",
        product_name="SmartMeter Gateway",
        product_version="3.2.1",
        contact_email="psirt@euroedge.example.eu",
    )
    sarif = export_sarif(report)

    print("=== 24h ENISA SRP Markdown ===")
    print(render_srp_markdown(srp_bundle))
    print("=== SARIF Version ===", sarif["version"])
    assert report.valid is True
    assert len(matches) == 1


if __name__ == "__main__":
    main()
