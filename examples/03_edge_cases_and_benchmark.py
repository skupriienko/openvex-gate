"""Example 03: Edge cases (orphaned PURLs, CSAF disjointness) and Rust worker benchmark."""

from __future__ import annotations

import json
import time

from cra_csaf_openvex_linter import cross_check_artifacts, parse_purl, semver_matches
from cra_csaf_openvex_linter.rust_core import get_worker_client


def main() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "zlib", "version": "1.3.1", "purl": "pkg:generic/zlib@1.3.1"}],
    }
    bad_csaf = {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": "Edge Case Advisory",
            "publisher": {"name": "Example"},
            "tracking": {"id": "EX-1", "status": "draft"},
        },
        "product_tree": {
            "full_product_names": [
                {
                    "product_id": "PID-ORPHAN",
                    "name": "Missing Package",
                    "product_identification_helper": {"purl": "pkg:pypi/missing-pkg@0.1.0"},
                }
            ]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-7777",
                "product_status": {
                    "known_affected": ["PID-ORPHAN"],
                    "known_not_affected": ["PID-ORPHAN"],
                },
            }
        ],
    }

    report = cross_check_artifacts(sbom, csaf_doc=bad_csaf)
    assert report.valid is False
    print("Detected edge-case errors:", report.summary["errors"])

    client = get_worker_client()
    t0 = time.perf_counter()
    for _ in range(100):
        parse_purl("pkg:pypi/cryptography@43.0.1")
        semver_matches("43.0.1", ">=42.0.0 <44.0.0")
    elapsed = time.perf_counter() - t0
    print(json.dumps({"backend": client.backend, "elapsed_seconds": round(elapsed, 4)}, indent=2))


if __name__ == "__main__":
    main()
