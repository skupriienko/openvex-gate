"""Example 01: Quickstart SBOM + OpenVEX + CSAF 2.0 cross-linting."""

from __future__ import annotations

import json

from openvex_gate import cross_check_artifacts


def main() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"name": "openssl", "version": "3.0.13", "purl": "pkg:generic/openssl@3.0.13"},
            {"name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
        ],
    }
    openvex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.eu/vex/quickstart-01",
        "author": "Security Team",
        "timestamp": "2026-12-07T09:00:00Z",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-1001"},
                "products": [{"@id": "pkg:generic/openssl@3.0.13"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
            }
        ],
    }

    report = cross_check_artifacts(sbom, openvex_doc=openvex)
    print(json.dumps(report.to_dict(), indent=2))
    assert report.valid is True  # noqa: S101


if __name__ == "__main__":
    main()
