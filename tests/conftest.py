"""Shared test fixtures for `cra-csaf-openvex-linter`."""

from __future__ import annotations

from typing import Any

import pytest


@pytest.fixture
def sample_cyclonedx_sbom() -> dict[str, Any]:
    """Return a valid CycloneDX 1.6 SBOM fixture."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "name": "eu-gateway-firmware",
                "version": "2.4.0",
                "purl": "pkg:generic/acme/eu-gateway-firmware@2.4.0",
            }
        },
        "components": [
            {
                "name": "openssl",
                "version": "3.0.13",
                "purl": "pkg:generic/openssl@3.0.13",
                "bom-ref": "comp-openssl",
            },
            {
                "name": "requests",
                "version": "2.32.3",
                "purl": "pkg:pypi/requests@2.32.3",
                "bom-ref": "comp-requests",
            },
        ],
    }


@pytest.fixture
def sample_spdx_sbom() -> dict[str, Any]:
    """Return a valid SPDX 2.3 SBOM fixture."""
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "eu-gateway-spdx",
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-openssl",
                "name": "openssl",
                "versionInfo": "3.0.13",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:generic/openssl@3.0.13",
                    }
                ],
            }
        ],
    }


@pytest.fixture
def sample_openvex() -> dict[str, Any]:
    """Return a valid OpenVEX v0.2.0 fixture."""
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.eu/vex/2026-001",
        "author": "Acme PSIRT",
        "timestamp": "2026-12-07T10:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-1001"},
                "products": [{"@id": "pkg:generic/openssl@3.0.13"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
            },
            {
                "vulnerability": {"name": "CVE-2026-2002"},
                "products": [{"@id": "pkg:pypi/requests@2.32.3"}],
                "status": "affected",
                "action_statement": "Upgrade requests to 2.33.0 in next hotfix.",
            },
        ],
    }


@pytest.fixture
def sample_csaf() -> dict[str, Any]:
    """Return a valid OASIS CSAF 2.0 fixture."""
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": "Acme Gateway Security Advisory",
            "publisher": {"category": "vendor", "name": "Acme EU GmbH", "namespace": "https://example.eu"},
            "tracking": {
                "id": "ACME-2026-01",
                "status": "final",
                "version": "1",
                "initial_release_date": "2026-12-07T00:00:00Z",
                "current_release_date": "2026-12-07T00:00:00Z",
            },
            "distribution": {"tlp": {"label": "GREEN"}},
        },
        "product_tree": {
            "full_product_names": [
                {
                    "product_id": "PID-OPENSSL",
                    "name": "OpenSSL 3.0.13",
                    "product_identification_helper": {"purl": "pkg:generic/openssl@3.0.13"},
                }
            ]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-1001",
                "product_status": {"known_not_affected": ["PID-OPENSSL"]},
                "flags": [{"label": "vulnerable_code_not_in_execute_path", "product_ids": ["PID-OPENSSL"]}],
            }
        ],
    }
