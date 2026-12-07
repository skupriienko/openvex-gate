"""SARIF 2.1.0 exporter for CI/CD and GitHub Code Scanning."""

from __future__ import annotations

from typing import Any

from .models import LintReport

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

_SEVERITY_TO_LEVEL: dict[str, str] = {
    "error": "error",
    "warning": "warning",
    "note": "note",
}


def export_sarif(report: LintReport, *, tool_version: str = "1.0.0") -> dict[str, Any]:
    """Convert a `LintReport` into a valid SARIF 2.1.0 JSON dictionary."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.message},
                "defaultConfiguration": {
                    "level": _SEVERITY_TO_LEVEL.get(finding.severity, "warning")
                },
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SEVERITY_TO_LEVEL.get(finding.severity, "warning"),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.artifact},
                        },
                        "logicalLocations": [
                            {"fullyQualifiedName": finding.pointer}
                        ],
                    }
                ],
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cra-csaf-openvex-linter",
                        "version": tool_version,
                        "informationUri": "https://github.com/skupriienko/cra-csaf-openvex-linter",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
