# Architecture — `openvex-gate` (`v1.0.1`)

`openvex-gate` is an **EU Cyber Resilience Act (CRA) Article 14** CSAF 2.0 and OpenVEX v0.2.0 linter designed for stateless CI/CD PR gates, CLI audits, and stdio MCP tool calls. It cross-lints **CycloneDX/SPDX SBOMs**, **CSAF 2.0**, **OpenVEX v0.2.0**, **ENISA EUVD** matches, and **24-hour ENISA Single Reporting Platform (SRP)** bundles with **zero runtime Python dependencies** (`>=3.11` stdlib) and a **Pure Safe Rust (`#![forbid(unsafe_code)]`)** hot-path acceleration core.

## Cross-Lint & SRP Bundle Pipeline

```text
  CycloneDX / SPDX SBOM  +  CSAF 2.0  +  OpenVEX v0.2.0  +  EUVD Feed
                                 |
                                 v
  +-------------------------------------------------------------------+
  |  src/openvex_gate/ (28 exported symbols, Python >=3.11 stdlib)    |
  |  Cross-lint PURLs | Mandatory VEX justifications | EUVD matching  |
  +---------------------------------+---------------------------------+
                                    |
                  +-----------------+-----------------+
                  |                                   |
                  v                                   v
  +-------------------------------+  +--------------------------------+
  |  rust/ (Pure Safe Rust)       |  |  Pure-Python Stdlib Fallback   |
  |  #![forbid(unsafe_code)]      |  |  (deterministic parity)        |
  +-------------------------------+  +--------------------------------+
                                    |
                                    v
  +-------------------------------------------------------------------+
  |  cli.py (6 subcommands)       |  mcp_server.py (openvex-gate-mcp) |
  |  match-euvd | generate-srp-bundle | export-sarif | benchmark      |
  +-------------------------------------------------------------------+
```

## Module Breakdown (`src/openvex_gate/` & `rust/`)

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| Public Python API | `src/openvex_gate/__init__.py` | Exposes 28 typed exported symbols for programmatic integration |
| CLI Entrypoint | `src/openvex_gate/cli.py` | Supports `match-euvd`, `generate-srp-bundle`, `export-sarif`, `verify-license`, `benchmark`, `mcp` |
| MCP Server | `src/openvex_gate/mcp_server.py` | Stdio MCP server entrypoint (`openvex-gate-mcp`) exposing deterministic validation tools |
| Rust Hot-Path Crate | `rust/` | Pure Safe Rust (`#![forbid(unsafe_code)]`) crate with automatic Python fallback |
| Quickstart | `examples/01_quickstart.py` | Runnable end-to-end verification script |
| Test Suites | `tests/` | Unit, integration, property, and mutation/fuzz test suites |

## Compliance Surfaces (Regulation (EU) 2024/2847)

1. **Orphaned PURL Detection:** Flags VEX statements referencing Package URLs (`pkg:...`) that do not exist in the accompanying CycloneDX or SPDX SBOM.
2. **Mandatory VEX Justifications:** Ensures `not_affected` statements declare explicit justification reasons (e.g., `code_not_present`, `code_not_reachable`) matching CISA VEX and OpenVEX v0.2.0 semantics.
3. **ENISA EUVD Matching (`match-euvd`):** Cross-references vulnerability records against ENISA European Vulnerability Database (EUVD) identifiers.
4. **24-Hour SRP Early-Warning Bundles (`generate-srp-bundle`):** Assembles structured artifacts aiding engineering compliance with EU CRA Article 14's 24-hour reporting deadline.
5. **SARIF Export (`export-sarif`):** Emits CI-friendly SARIF findings for automated PR gating and code-scanning integration.

## Failure Modes & Effects Analysis (AIAG-VDA FMEA)

| ID | Failure Mode | Effect | S | O | D | AP | Mitigation |
| :--- | :--- | :--- | :-: | :-: | :-: | :-: | :--- |
| OV-01 | VEX statement references orphaned PURL | False suppression of live vulnerability | 9 | 4 | 2 | High | Cross-lint every VEX statement against SBOM PURL set |
| OV-02 | `not_affected` omits mandatory justification | Failed EU CRA / CISA VEX audit | 8 | 4 | 2 | High | Enforce explicit justification enum check |
| OV-03 | Missed 24h ENISA SRP early-warning bundle | Regulation (EU) 2024/2847 Art. 14 breach | 10 | 3 | 3 | High | `generate-srp-bundle` automates pre-flight packaging |
| OV-04 | Rust crate unavailable in target runtime | Native acceleration skipped | 5 | 4 | 2 | Low | Transparent fallback to pure-Python stdlib engine |
| OV-05 | Tool mistaken for binary CVE scanner | Undiscovered vulnerabilities in un-scanned bins | 9 | 3 | 3 | High | Document explicit boundary; pair with Syft/Trivy/Grype |
| OV-06 | Malformed CycloneDX/SPDX/CSAF JSON | Crashed CI pipeline | 7 | 4 | 2 | Med | Strict input validation returning deterministic exit codes |

## Operational Runbook

```bash
# Install editable in Python 3.11+
pip install -e .

# Run local benchmark
openvex-gate benchmark --json

# Run bundled quickstart verification script
python examples/01_quickstart.py

# Available CLI subcommands:
# match-euvd | generate-srp-bundle | export-sarif | verify-license | benchmark | mcp
```

## Explicit Architectural Non-Goals

- **Not a Binary Vulnerability Scanner:** Does not decompile binaries or discover unknown CVEs; feed it SBOMs generated by **Syft**, **Trivy**, or **cdxgen**.
- **Not a Legal Filing Agent:** Pre-flight checks and 24h ENISA SRP bundles aid engineering teams; manufacturers retain legal filing responsibility under EU CRA.
- **Not a Persistent Telemetry Daemon:** Built strictly for stateless CI/CD PR gates, CLI audits, and MCP tool calls.

## Quality & Verification

- `tests/` covers unit, integration, property, and mutation/fuzz test suites.
- `rust/` enforces `#![forbid(unsafe_code)]` with automatic Python fallback parity.
- Licensed under Apache-2.0 (`LICENSE`).

## Related Documentation

- [README](../README.md)
- [Specification](spec.md)
- [Competitive Research](COMPETITIVE_RESEARCH.md)
- [Quickstart Example](../examples/01_quickstart.py)
- [License](../LICENSE)

## Compatibility Summary

- Requires Python `>=3.11` with zero third-party runtime dependencies.
- Works seamlessly alongside `Syft`, `Trivy`, `Grype`, and `vexctl` inside automated CI/CD pipelines.
- Runs identically on Linux and macOS without a background daemon.
- Exposes deterministic MCP tools over stdio via `openvex-gate-mcp`.

## Supported Input Formats

| Format | Role in `openvex-gate` | Key Validation Check |
| :--- | :--- | :--- |
| CycloneDX / SPDX SBOM | Component inventory | PURL extraction for orphan detection |
| CSAF 2.0 | Vendor security advisory | Cross-lint consistency with SBOM/VEX |
| OpenVEX v0.2.0 | Exploitability statement | Mandatory `not_affected` justification |
| ENISA EUVD | EU vulnerability ID feed | Correlation via `match-euvd` |
| 24h SRP Bundle | Art. 14 early-warning package | Generated via `generate-srp-bundle` |
