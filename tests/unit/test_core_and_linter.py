"""Unit tests for PURL/SemVer, SBOM extraction, CSAF/OpenVEX linting, EUVD, SRP, SARIF, and licensing."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import pytest

from cra_csaf_openvex_linter import (
    check_license,
    cross_check_artifacts,
    export_sarif,
    extract_sbom_components,
    generate_srp_bundle,
    lint_csaf_document,
    lint_openvex_document,
    match_euvd,
    parse_euvd_records,
    parse_purl,
    render_srp_markdown,
    require_pro_license,
    semver_matches,
)
from cra_csaf_openvex_linter.rust_core import RustWorkerClient


def test_rust_worker_and_fallback_parity() -> None:
    rust_client = RustWorkerClient(use_worker=True)
    py_client = RustWorkerClient(use_worker=False)
    try:
        assert rust_client.ping()["status"] == "pong"
        assert py_client.ping()["backend"] == "python_fallback"

        r_purl = rust_client.parse_purl("pkg:PyPI/Requests@2.32.3?vcs=git#src")
        p_purl = py_client.parse_purl("pkg:PyPI/Requests@2.32.3?vcs=git#src")
        assert r_purl.canonical == p_purl.canonical == "pkg:pypi/requests@2.32.3"

        assert rust_client.semver_matches("2.32.3", ">=2.31.0 <3.0.0") is True
        assert py_client.semver_matches("2.32.3", ">=2.31.0 <3.0.0") is True
        assert rust_client.semver_matches("3.0.0", "^2.31.0") is False
        assert py_client.semver_matches("3.0.0", "^2.31.0") is False
    finally:
        rust_client.close()
        py_client.close()


def test_extract_cyclonedx_and_spdx(
    sample_cyclonedx_sbom: dict[str, Any],
    sample_spdx_sbom: dict[str, Any],
) -> None:
    fmt_cdx, comps_cdx, findings_cdx = extract_sbom_components(sample_cyclonedx_sbom)
    assert fmt_cdx == "CycloneDX-1.6"
    assert len(comps_cdx) == 3
    assert not findings_cdx

    fmt_spdx, comps_spdx, findings_spdx = extract_sbom_components(sample_spdx_sbom)
    assert fmt_spdx == "SPDX-2.3"
    assert len(comps_spdx) == 1
    assert comps_spdx[0].canonical_purl == "pkg:generic/openssl@3.0.13"
    assert not findings_spdx


def test_cross_check_valid_bundle(
    sample_cyclonedx_sbom: dict[str, Any],
    sample_csaf: dict[str, Any],
    sample_openvex: dict[str, Any],
) -> None:
    report = cross_check_artifacts(
        sample_cyclonedx_sbom,
        csaf_doc=sample_csaf,
        openvex_doc=sample_openvex,
    )
    assert report.valid is True
    assert report.orphaned_purls == []
    assert report.summary["errors"] == 0


def test_csaf_disjointness_and_openvex_missing_justification(
    sample_csaf: dict[str, Any],
    sample_openvex: dict[str, Any],
) -> None:
    sample_csaf["vulnerabilities"][0]["product_status"]["known_affected"] = ["PID-OPENSSL"]
    _, _, csaf_findings = lint_csaf_document(sample_csaf)
    assert any(f.rule_id == "CRA-CSAF-006" for f in csaf_findings)

    del sample_openvex["statements"][0]["justification"]
    del sample_openvex["statements"][1]["action_statement"]
    _, _, vex_findings = lint_openvex_document(sample_openvex)
    rule_ids = {f.rule_id for f in vex_findings}
    assert "CRA-VEX-006" in rule_ids
    assert "CRA-VEX-007" in rule_ids


def test_orphaned_purl_and_euvd_matching(
    sample_cyclonedx_sbom: dict[str, Any],
    sample_openvex: dict[str, Any],
) -> None:
    sample_openvex["statements"].append(
        {
            "vulnerability": {"name": "CVE-2026-9999"},
            "products": [{"@id": "pkg:npm/nonexistent-pkg@1.0.0"}],
            "status": "fixed",
        }
    )
    euvd_entries = parse_euvd_records(
        [
            {
                "euvd_id": "EUVD-2026-0007",
                "cve_id": "CVE-2026-3003",
                "exploited": True,
                "affected_ranges": {"pkg:generic/openssl": ">=3.0.0 <3.0.15"},
                "severity": "CRITICAL",
                "cvss_score": 9.8,
            }
        ]
    )
    _, comps, _ = extract_sbom_components(sample_cyclonedx_sbom)
    matches = match_euvd(comps, [], euvd_entries)
    assert len(matches) == 1
    assert matches[0].exploited is True

    report = cross_check_artifacts(
        sample_cyclonedx_sbom,
        openvex_doc=sample_openvex,
        euvd_matches=matches,
    )
    assert report.valid is False
    assert "pkg:npm/nonexistent-pkg@1.0.0" in report.orphaned_purls
    rule_ids = {f.rule_id for f in report.findings}
    assert "CRA-ORPHAN-001" in rule_ids
    assert "CRA-EUVD-001" in rule_ids

    sarif = export_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2

    srp = generate_srp_bundle(report, manufacturer_name="Acme EU", product_name="Gateway")
    assert len(srp["actively_exploited_vulnerabilities"]) == 1
    md = render_srp_markdown(srp)
    assert "EUVD-2026-0007" in md


def test_license_guard_dynamic_hmac_token() -> None:
    free_status = check_license(enforce=False)
    assert free_status.valid is True
    assert free_status.tier == "community_seed_apache2"

    secret = "test-signing-" + "key-material"
    payload = "org_acme_2026"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    valid_token = f"{payload}.{sig}"

    pro_status = require_pro_license(valid_token, signing_secret=secret, enforce=True)
    assert pro_status.valid is True
    assert pro_status.tier == "commercial_enterprise"

    with pytest.raises(PermissionError):
        require_pro_license("invalid.token", signing_secret=secret, enforce=True)


def test_purl_and_semver_helpers() -> None:
    parsed = parse_purl("pkg:maven/org.example/lib@1.2.3")
    assert parsed.namespace == "org.example"
    assert semver_matches("1.2.3", "~1.2.0") is True
