---
name: cra-csaf-openvex-linter
description: Deterministic EU CRA (Regulation (EU) 2024/2847) CSAF 2.0, OpenVEX v0.2.0, CycloneDX/SPDX SBOM, ENISA EUVD & 24h Art. 14 ENISA SRP Bundle Linter.
---

# `cra-csaf-openvex-linter` Agent Skill

## Quick CLI Commands

- `cra-csaf-openvex-linter lint --sbom sbom.json --csaf csaf.json --openvex vex.json`
- `cra-csaf-openvex-linter cross-check --sbom sbom.json --openvex vex.json`
- `cra-csaf-openvex-linter match-euvd --sbom sbom.json --euvd-snapshot euvd.json`
- `cra-csaf-openvex-linter generate-srp-bundle --sbom sbom.json --euvd-snapshot euvd.json --out-dir ./srp-bundle`
- `cra-csaf-openvex-linter export-sarif --sbom sbom.json --openvex vex.json --out results.sarif`
- `cra-csaf-openvex-linter verify-license`
- `cra-csaf-openvex-linter benchmark --iterations 500`
- `cra-csaf-openvex-linter-mcp` (Stdio MCP `2026-07-28`)

## MCP Tools

1. `cra_lint_bundle` — Full SBOM + CSAF 2.0 + OpenVEX v0.2.0 + EUVD compliance lint
2. `cra_cross_check_vex` — Cross-check SBOM PURLs against OpenVEX/CSAF statements
3. `cra_match_euvd` — Match SBOM/VEX CVEs against ENISA EUVD exploited vulnerabilities
4. `cra_generate_srp_bundle` — Generate pre-filled 24h EU CRA Art. 14 ENISA SRP JSON + Markdown bundle
5. `cra_export_sarif` — Export lint findings as SARIF 2.1.0 JSON
6. `cra_parse_purl_semver` — Parse Package URLs and evaluate SemVer ranges
7. `cra_verify_license` — Check Community Seed / Commercial Enterprise license status
