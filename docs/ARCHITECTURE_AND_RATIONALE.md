# Architecture & Rationale

## Design Goals

`cra-csaf-openvex-linter` is a **100% deterministic** CI/CD compliance gate for **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** vulnerability handling and **Article 14 ENISA Single Reporting Platform (SRP)** 24-hour Early Warning preparation.

1. **Zero Runtime Python Dependencies:** Uses Python `>=3.11` stdlib only (`dependencies = []`) to eliminate transitive supply-chain exposure in security pipelines.
2. **Pure Safe Rust Subprocess Worker (`RB-ENG-11`):**
   - `rust/src/{lib.rs,main.rs}` enforce `#![forbid(unsafe_code)]` with zero external crates and zero `cdylib`/`ctypes`/`pyo3`/`unsafe` FFI boundaries.
   - Python communicates with `cra-csaf-worker --worker` over a persistent JSON-line stdio pipe (`rust_core/worker.py`) and automatically falls back to `rust_core/fallback.py` when the binary is absent.
3. **Cross-Artifact Invariant:**
   - Every PURL referenced in OASIS CSAF `2.0` or OpenVEX `v0.2.0` must resolve to an extracted CycloneDX `1.5/1.6` or SPDX `2.3/3.0` SBOM component (`CRA-ORPHAN-001`).
   - OpenVEX `not_affected` statements require a canonical justification enum (`CRA-VEX-006`); `affected` statements require an `action_statement` (`CRA-VEX-007`).
   - CSAF `product_status` arrays must be mutually disjoint (`CRA-CSAF-006`).
   - Actively exploited ENISA EUVD entries without VEX/CSAF coverage fail the gate (`CRA-EUVD-001`) and populate the 24h ENISA SRP bundle.
