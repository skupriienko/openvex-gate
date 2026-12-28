---
name: openvex-gate
description: Deterministic EU CRA (Regulation (EU) 2024/2847) CSAF 2.0, OpenVEX v0.2.0, CycloneDX/SPDX SBOM, ENISA EUVD & 24h Art. 14 ENISA SRP Bundle Linter.
---

# `openvex-gate` Agent Skill

## Quick CLI Commands

- `openvex-gate lint --sbom sbom.json --csaf csaf.json --openvex vex.json`
- `openvex-gate cross-check --sbom sbom.json --openvex vex.json`
- `openvex-gate match-euvd --sbom sbom.json --euvd-snapshot euvd.json`
- `openvex-gate generate-srp-bundle --sbom sbom.json --euvd-snapshot euvd.json --out-dir ./srp-bundle`
- `openvex-gate export-sarif --sbom sbom.json --openvex vex.json --out results.sarif`
- `openvex-gate verify-license`
- `openvex-gate benchmark --iterations 500`
- `openvex-gate-mcp` (Stdio MCP `2026-07-28`)

## MCP Tools

1. `cra_lint_bundle` — Full SBOM + CSAF 2.0 + OpenVEX v0.2.0 + EUVD compliance lint
2. `cra_cross_check_vex` — Cross-check SBOM PURLs against OpenVEX/CSAF statements
3. `cra_match_euvd` — Match SBOM/VEX CVEs against ENISA EUVD exploited vulnerabilities
4. `cra_generate_srp_bundle` — Generate pre-filled 24h EU CRA Art. 14 ENISA SRP JSON + Markdown bundle
5. `cra_export_sarif` — Export lint findings as SARIF 2.1.0 JSON
6. `cra_parse_purl_semver` — Parse Package URLs and evaluate SemVer ranges
7. `cra_verify_license` — Check Community Seed / Commercial Enterprise license status
