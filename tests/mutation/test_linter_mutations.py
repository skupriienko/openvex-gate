"""Mutation tests verifying lint gates catch single-field semantic regressions."""

from __future__ import annotations

import copy
from typing import Any

from cra_csaf_openvex_linter import cross_check_artifacts


def test_mutation_removing_openvex_justification_fails_gate(
    sample_cyclonedx_sbom: dict[str, Any],
    sample_openvex: dict[str, Any],
) -> None:
    mutated = copy.deepcopy(sample_openvex)
    mutated["statements"][0]["justification"] = "not_a_real_justification"
    report = cross_check_artifacts(sample_cyclonedx_sbom, openvex_doc=mutated)
    assert report.valid is False
    assert any(f.rule_id == "CRA-VEX-006" for f in report.findings)


def test_mutation_conflicting_openvex_statuses_fails_gate(
    sample_cyclonedx_sbom: dict[str, Any],
    sample_openvex: dict[str, Any],
) -> None:
    mutated = copy.deepcopy(sample_openvex)
    mutated["statements"].append(
        {
            "vulnerability": {"name": "CVE-2026-1001"},
            "products": [{"@id": "pkg:generic/openssl@3.0.13"}],
            "status": "affected",
            "action_statement": "Patch immediately",
        }
    )
    report = cross_check_artifacts(sample_cyclonedx_sbom, openvex_doc=mutated)
    assert report.valid is False
    assert any(f.rule_id == "CRA-VEX-008" for f in report.findings)
