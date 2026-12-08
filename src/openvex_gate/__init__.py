"""Zero-dependency EU CRA CSAF 2.0, OpenVEX v0.2.0, SBOM & ENISA EUVD/SRP Linter."""

from __future__ import annotations

from .euvd import fetch_euvd_live, load_euvd_snapshot, match_euvd, parse_euvd_records
from .license_guard import LicenseStatus, check_license, require_pro_license, verify_signed_token
from .linter import cross_check_artifacts, lint_csaf_document, lint_openvex_document
from .models import EuvdEntry, EuvdMatch, Finding, LintReport, SbomComponent, VexStatement
from .rust_core import ParsedPurl, RustWorkerClient, SemVer, parse_purl, parse_semver, semver_matches
from .sarif import export_sarif
from .sbom import extract_sbom_components
from .srp_bundle import generate_srp_bundle, render_srp_markdown

__version__ = "1.0.1"

__all__ = [
    "EuvdEntry",
    "EuvdMatch",
    "Finding",
    "LicenseStatus",
    "LintReport",
    "ParsedPurl",
    "RustWorkerClient",
    "SbomComponent",
    "SemVer",
    "VexStatement",
    "__version__",
    "check_license",
    "cross_check_artifacts",
    "export_sarif",
    "extract_sbom_components",
    "fetch_euvd_live",
    "generate_srp_bundle",
    "lint_csaf_document",
    "lint_openvex_document",
    "load_euvd_snapshot",
    "match_euvd",
    "parse_euvd_records",
    "parse_purl",
    "parse_semver",
    "render_srp_markdown",
    "require_pro_license",
    "semver_matches",
    "verify_signed_token",
]
