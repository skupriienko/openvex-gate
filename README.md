# `cra-csaf-openvex-linter`

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Rust: Safe #![forbid(unsafe_code)]](https://img.shields.io/badge/Rust-Safe%20Worker-orange.svg)](rust/src/lib.rs)
[![MCP: 2026-07-28](https://img.shields.io/badge/MCP-2026--07--28-green.svg)](src/cra_csaf_openvex_linter/mcp_server.py)

**Deterministic EU Cyber Resilience Act (Regulation (EU) 2024/2847) CI/CD Linter** for CycloneDX `1.5/1.6` & SPDX `2.3/3.0` SBOMs, OASIS CSAF `2.0`, OpenVEX `v0.2.0`, **ENISA EUVD (`euvd.enisa.europa.eu`)** exploited-CVE matching, **SARIF 2.1.0** export, and pre-filled **24h Article 14 ENISA SRP** notification bundles.

---

## Key Capabilities

- **Zero Runtime Python Dependencies (`dependencies = []`):** Runs on Python `>=3.11` stdlib only.
- **Pure Safe Rust Worker (`cra-csaf-worker`):** `#![forbid(unsafe_code)]` persistent `--worker` JSON-line stdio subprocess IPC for PURL canonicalization and SemVer 2.0.0 range evaluation, with automatic Python fallback (`rust_core/`).
- **SBOM + CSAF 2.0 + OpenVEX v0.2.0 Cross-Linter:**
  - Enforces CSAF `product_status` disjointness (`known_affected` vs `known_not_affected` vs `fixed`).
  - Enforces mandatory OpenVEX `justification` enums on `not_affected` and `action_statement` on `affected`.
  - Detects orphaned PURLs referenced in VEX/CSAF that are absent from the SBOM (`CRA-ORPHAN-001`).
- **ENISA EUVD Matcher & 24h Art. 14 ENISA SRP Bundle:**
  - Supports deterministic offline EUVD JSON snapshots and bounded HTTPS queries (`timeout=20s`) to `euvd.enisa.europa.eu`.
  - Generates pre-filled **24h Early Warning / 72h Notification / 14d Final Report** JSON + Markdown bundles for manual upload to the ENISA SRP portal (no public submission API).
- **CLI & Stdio MCP `2026-07-28` Server:** 8 CLI subcommands and 7 MCP tools with a strict 4 MiB stdio frame guard.

---

## Installation

```bash
pip install cra-csaf-openvex-linter
# Optional: build the Safe Rust worker for accelerated PURL/SemVer matching
cargo build --release --manifest-path rust/Cargo.toml
```

---

## Quickstart

```bash
cra-csaf-openvex-linter lint \
  --sbom sbom.json \
  --csaf csaf.json \
  --openvex vex.json \
  --euvd-snapshot euvd.json \
  --json
```

See [docs/USAGE_AND_EXAMPLES.md](docs/USAGE_AND_EXAMPLES.md) and [docs/ARCHITECTURE_AND_RATIONALE.md](docs/ARCHITECTURE_AND_RATIONALE.md) for full details.

---

## When NOT to Use

- **Not a Vulnerability Scanner:** This tool does not decompile binaries or scan source trees for unknown CVEs; feed it SBOMs from Syft/Trivy/cdxgen and VEX/CSAF advisories.
- **Not a Legal Filing Agent:** Passing lint checks (`valid: true`) and generated 24h ENISA SRP bundles are technical pre-flight aids only; manufacturers remain solely responsible under Regulation (EU) 2024/2847.
- **Not a Live Telemetry Daemon:** Designed for stateless CI/CD PR gates, local CLI audits, and MCP agent tool calls.

---

## Licensing (Open-Core Dual Contour)

- **Open-Source Core (`Apache-2.0`):** Local CLI, SBOM/CSAF/OpenVEX cross-linter, offline EUVD matcher, SARIF 2.1.0 exporter, and Safe Rust worker (`LICENSE`).
- **Community Seed Grant (`$0/mo`):** Free for individuals, OSS, and organizations with `<200` employees AND `<$10M` annual revenue (`LICENSE-COMMERCIAL.md`).
- **Commercial Enterprise (`$169/mo`):** Required for organizations with `>=200` employees or `>=$10M` revenue, or managed multi-tenant GRC hosting (`CRA_LINTER_ENFORCE_LICENSE=1`).

---

## Links

- **Homepage:** [https://skupriienko.github.io/](https://skupriienko.github.io/)
- **Repository:** [https://github.com/skupriienko/cra-csaf-openvex-linter](https://github.com/skupriienko/cra-csaf-openvex-linter)
- **Interactive Lab:** [https://skupriienko.github.io/#ai-lab](https://skupriienko.github.io/#ai-lab)
- **Issues:** [https://github.com/skupriienko/cra-csaf-openvex-linter/issues](https://github.com/skupriienko/cra-csaf-openvex-linter/issues)
