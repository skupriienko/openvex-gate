# Changelog

## [1.0.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.0.1] - 2026-12-08

- Renamed repository and Python package to `openvex-gate` (`openvex_gate`).
- Added `docs/spec.md`, verified `examples/`, and polished `README.md` and package metadata.
- Verified `pytest`, CLI entrypoints, and Rust checks (where applicable).

All notable changes to `openvex-gate` will be documented in this file.

## [1.0.0] - 2026-12-07

### Added
- **Core Python Engine (`>=3.11`, zero runtime dependencies):**
  - Package URL (`pkg:type/namespace/name@version`) parser, canonicalizer, and SemVer range evaluator.
  - CycloneDX `1.5` / `1.6` and SPDX `2.3` / `3.0` SBOM component & PURL extractor.
  - OASIS CSAF `2.0` and OpenVEX `v0.2.0` semantic cross-linter (`product_status` disjointness, mandatory `justification` enum for `not_affected`, mandatory `action_statement` for `affected`, orphaned SBOM PURL detection).
  - ENISA EUVD (`euvd.enisa.europa.eu`) exploited-CVE matcher supporting deterministic offline JSON snapshots and bounded HTTPS queries (`timeout=20s`).
  - Pre-filled 24h EU CRA Article 14 ENISA Single Reporting Platform (SRP) bundle generator (JSON + Markdown).
  - SARIF `2.1.0` exporter for GitHub Code Scanning / CI/CD integration.
  - Dual-contour `license_guard.py` (Apache-2.0 Community Seed `<200` employees & `<$10M` revenue; `$169/mo` Commercial Enterprise).
- **Pure Safe Rust Worker (`cra-csaf-worker`):**
  - `#![forbid(unsafe_code)]` persistent `--worker` JSON-line stdio subprocess IPC with automatic Python fallback (`rust_core/{worker.py,fallback.py}`).
- **CLI & MCP `2026-07-28` Server:**
  - `openvex-gate` CLI (`lint`, `cross-check`, `match-euvd`, `generate-srp-bundle`, `export-sarif`, `verify-license`, `benchmark`, `mcp`).
  - `openvex-gate-mcp` stdio JSON-RPC 2.0 server with 7 tools and 4 MiB frame guard.
