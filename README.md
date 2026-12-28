# `openvex-gate`

![Version](https://img.shields.io/badge/version-1.0.1-blue)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**EU CRA CSAF 2.0 & OpenVEX Linter** — Prevent EU Cyber Resilience Act (CRA) Article 14 compliance gaps in CI/CD. Cross-lints CycloneDX/SPDX SBOMs, CSAF 2.0, OpenVEX v0.2.0, ENISA EUVD matches, and 24h SRP bundles.

## The Problem

Shipping products into the EU under Regulation (EU) 2024/2847 fails audits when VEX statements reference orphaned PURLs, omit mandatory justifications, or miss 24-hour ENISA SRP early-warning deadlines. Manual spreadsheet reconciliation breaks on every release.

## Quickstart & Verified Examples

Install editable or from source in Python 3.11+:

```bash
pip install -e .
openvex-gate benchmark --json
python examples/01_quickstart.py
```

Key capabilities:

- **Zero Runtime Python Dependencies:** Runs on Python `>=3.11` standard library.
- **Deterministic Validation:** Repeatable pass/fail outputs suited for CI/CD gates and pre-flight audits.
- **Pure Safe Rust Acceleration:** Uses `#![forbid(unsafe_code)]` Rust core with automatic Python fallback.
- **MCP Server (`openvex-gate-mcp`):** Exposes deterministic validation tools over stdio MCP.

## Technical Architecture & Specialist Reference

See [docs/spec.md](docs/spec.md) for the full technical specification, schema rules, and exit codes.

- `src/openvex_gate/__init__.py`: Public Python API (28 exported symbols).
- `src/openvex_gate/cli.py`: CLI entrypoint supporting `match-euvd, generate-srp-bundle, export-sarif, verify-license, benchmark, mcp` subcommands.
- `src/openvex_gate/mcp_server.py`: Stdio MCP server entrypoint (`openvex-gate-mcp`).
- `rust/`: Pure Safe Rust (`#![forbid(unsafe_code)]`) crate for hot-path checks.
- `examples/01_quickstart.py`: Runnable end-to-end verification script.
- `tests/`: Unit, integration, property, and mutation/fuzz test suites.

## Competitive Comparison Matrix

| Dimension | `openvex-gate` | `openvex/vexctl` | `anchore/grype` | `aquasecurity/trivy` |
| :--- | :---: | :---: | :---: | :---: |
| **EU CRA Art. 14 / 24h SRP Bundles** | Yes | No | No | No |
| **ENISA EUVD Cross-Linting** | Yes | No | No | No |
| **CSAF 2.0 + OpenVEX v0.2.0 + SBOM** | Yes (cross-lint) | OpenVEX author/sign | OpenVEX consumer | OpenVEX consumer |
| **SARIF Export + MCP Stdio** | Yes | No | JSON/SARIF | SARIF |
| **Zero Runtime Python Deps** | Yes (`stdlib` + Rust) | Go binary | Go binary | Go binary |

See [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full details and verified citations.

## When NOT to Use

- **Not a Binary Vulnerability Scanner:** Does not decompile binaries or discover unknown CVEs; feed it SBOMs from Syft, Trivy, or cdxgen.
- **Not a Legal Filing Agent:** Pre-flight checks and 24h ENISA SRP bundles aid engineering teams; manufacturers remain legally responsible under EU CRA.
- **Not a Persistent Telemetry Daemon:** Built for stateless CI/CD PR gates, CLI audits, and MCP tool calls.

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/
