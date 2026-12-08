# `openvex-gate` Specification (v1.0.1)

## Overview

Prevent EU Cyber Resilience Act (CRA) Article 14 compliance gaps in CI/CD. Cross-lints CycloneDX/SPDX SBOMs, CSAF 2.0, OpenVEX v0.2.0, ENISA EUVD matches, and 24h SRP bundles.

## Problem Statement

Shipping products into the EU under Regulation (EU) 2024/2847 fails audits when VEX statements reference orphaned PURLs, omit mandatory justifications, or miss 24-hour ENISA SRP early-warning deadlines. Manual spreadsheet reconciliation breaks on every release.

## Public Python API (`openvex_gate`)

- `EuvdEntry`
- `EuvdMatch`
- `Finding`
- `LicenseStatus`
- `LintReport`
- `ParsedPurl`
- `RustWorkerClient`
- `SbomComponent`
- `SemVer`
- `VexStatement`
- `__version__`
- `check_license`
- `cross_check_artifacts`
- `export_sarif`
- `extract_sbom_components`
- `fetch_euvd_live`
- `generate_srp_bundle`
- `lint_csaf_document`
- `lint_openvex_document`
- `load_euvd_snapshot`
- `match_euvd`
- `parse_euvd_records`
- `parse_purl`
- `parse_semver`
- `render_srp_markdown`
- `require_pro_license`
- `semver_matches`
- `verify_signed_token`

## CLI Interface

Primary entrypoint: `openvex-gate`

Subcommands:

- `match-euvd`
- `generate-srp-bundle`
- `export-sarif`
- `verify-license`
- `benchmark`
- `mcp`

Exit codes:
- `0`: Validation passed or informational command succeeded.
- `1`: Validation failed (errors detected) or invalid arguments.

## MCP Server

Run `openvex-gate-mcp` for stdio Model Context Protocol integration.

## Rust Acceleration

Includes a Pure Safe Rust (`#![forbid(unsafe_code)]`) crate under `rust/` with deterministic Python fallback.

## Security & Determinism

- Zero `#![forbid(unsafe_code)]` violations across Python and Rust sources.
- Zero hardcoded credentials or secret tokens.
- Offline-first deterministic validation by default.
