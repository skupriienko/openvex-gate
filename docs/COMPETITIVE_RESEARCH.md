# Competitive Research — `openvex-gate` (`v1.0.1`)

## Executive Summary

Under the **EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847)** and **CISA VEX guidelines**, producing an SBOM is no longer sufficient—manufacturers must document whether known vulnerabilities are actually exploitable and meet strict reporting timelines (including Article 14's 24-hour early-warning notifications via ENISA's Single Reporting Platform). Open-source tools address adjacent layers: **`openvex/vexctl`** authors and cryptographically signs OpenVEX documents; **`anchore/grype`** and **`aquasecurity/trivy`** scan artifacts/SBOMs and consume OpenVEX files to suppress false positives. `openvex-gate` fills the **cross-linting and EU CRA compliance-gate** gap—validating CycloneDX/SPDX SBOMs against CSAF 2.0 and OpenVEX v0.2.0 statements, catching orphaned PURLs and missing justifications, matching ENISA EUVD entries, and assembling 24-hour SRP bundles with zero runtime Python dependencies.

## Key Research Findings

1. **EU CRA (Regulation (EU) 2024/2847) Drives VEX & SRP Readiness:** Manufacturers placing digital products on the EU market must triage dependencies, manage vulnerabilities transparently, and satisfy Article 14 early-warning obligations (`https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act`). Pairing SBOMs with validated VEX statements demonstrates auditable triage rather than raw scanner fatigue.
2. **OpenVEX & `vexctl` (OpenSSF) Standardize Lightweight VEX Authoring:** Managed under OpenSSF (`https://github.com/openvex/vexctl`, `https://openvex.dev/`), OpenVEX is a minimal, SBOM-agnostic format (CycloneDX/SPDX compatible) using CISA states (`not_affected`, `affected`, `fixed`, `under_investigation`). `vexctl` generates, signs (e.g., via cosign), merges, and attests OpenVEX documents, but does not cross-lint them against ENISA EUVD or build 24-hour SRP bundles.
3. **Grype (`anchore/grype`) Focuses on SBOM Scanning & Composite Risk Scoring:** Paired natively with Anchore's **Syft** (`https://github.com/anchore/grype`), Grype scans containers, filesystems, and SBOMs with CVSS + EPSS + CISA KEV composite scoring and natively ingests OpenVEX documents to filter non-exploitable CVEs. It is a vulnerability scanner rather than an EU CRA CSAF/SRP cross-linter.
4. **Trivy (`aquasecurity/trivy`) Covers Broad-Scope Security Scanning:** Apache-2.0 licensed Trivy (`https://github.com/aquasecurity/trivy`) scans containers, filesystems, Kubernetes, Terraform/IaC, secrets, and licenses, aggregating NVD, GHSA, and Linux distro advisories with evolving OpenVEX support. Like Grype, it discovers vulnerabilities rather than auditing EU CRA Article 14 compliance artifacts.
5. **Orphaned PURLs & Missing Justifications Break VEX Audits:** When dependencies upgrade across releases, stale VEX statements routinely reference PURLs that no longer exist in the latest SBOM or omit mandatory `not_affected` justification fields (`code_not_present`, `code_not_reachable`). Cross-linting SBOM + CSAF 2.0 + OpenVEX in CI prevents silent drift.
6. **ENISA EUVD Introduces EU-Specific Vulnerability Correlation:** EU CRA compliance increasingly references ENISA's European Vulnerability Database (EUVD) alongside NVD/GHSA, requiring tooling (`match-euvd`) that correlates SBOM/VEX records cleanly before generating SRP bundles.

## Competitor Profiles

### 1. `vexctl` (`openvex/vexctl`, OpenSSF, Apache-2.0)
- **URL:** `https://github.com/openvex/vexctl`
- **Strengths:** Official OpenVEX CLI for creating, merging, signing (cosign), and attesting OpenVEX v0.2.0 documents.
- **Limitations vs `openvex-gate`:** Does not cross-lint CycloneDX/SPDX SBOMs against CSAF 2.0, match ENISA EUVD records, or assemble 24-hour ENISA SRP bundles.

### 2. `Grype` (`anchore/grype`, Apache-2.0)
- **URL:** `https://github.com/anchore/grype`
- **Strengths:** Fast, focused dependency and SBOM vulnerability scanner (pairs with Syft) with CVSS + EPSS + CISA KEV risk scoring and native OpenVEX filtering.
- **Limitations vs `openvex-gate`:** Vulnerability discovery engine, not a CSAF 2.0 / OpenVEX / EUVD compliance cross-linter or SRP bundle generator.

### 3. `Trivy` (`aquasecurity/trivy`, Apache-2.0)
- **URL:** `https://github.com/aquasecurity/trivy`
- **Strengths:** All-in-one scanner covering containers, filesystems, Kubernetes, IaC (Terraform/CloudFormation), secrets, and licenses with broad advisory feeds.
- **Limitations vs `openvex-gate`:** Does not enforce EU CRA Article 14 24h SRP bundle generation, CSAF 2.0 cross-linting, or MCP stdio integration.

### 4. `Syft` (`anchore/syft`, Apache-2.0)
- **URL:** `https://github.com/anchore/syft`
- **Strengths:** Industry-standard SBOM generator emitting CycloneDX and SPDX inventories for containers and filesystems.
- **Limitations vs `openvex-gate`:** Generates SBOMs only (upstream input to `openvex-gate`); does not validate VEX statements or EUVD matches.

## Multi-Dimensional Comparison Matrix

| Dimension | `openvex-gate` | `openvex/vexctl` | `anchore/grype` | `aquasecurity/trivy` | `anchore/syft` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **EU CRA Art. 14 / 24h SRP Bundles** | Yes | No | No | No | No |
| **ENISA EUVD Cross-Matching** | Yes (`match-euvd`) | No | No | No | No |
| **CSAF 2.0 + OpenVEX Cross-Lint** | Yes | OpenVEX only | Consume only | Consume only | No |
| **Orphaned PURL Detection** | Yes | No | N/A | N/A | No |
| **OpenVEX Authoring & Signing** | Pre-flight lint | Yes (cosign) | No | No | No |
| **Binary / Container CVE Scanning** | No | No | Yes | Yes | No |
| **SBOM Generation (CycloneDX/SPDX)** | Input only | No | Via Syft | Yes | Yes |
| **IaC / Kubernetes / Secret Scanning** | No | No | No | Yes | No |
| **SARIF Export** | Yes (`export-sarif`) | No | Yes | Yes | No |
| **Built-In Stdio MCP Server** | Yes (`openvex-gate-mcp`) | No | No | No | No |

## When Competitors Are Strictly Superior

- **Choose `anchore/syft`** to generate CycloneDX or SPDX SBOMs from container images, filesystems, and package lockfiles.
- **Choose `anchore/grype`** for focused SBOM/dependency vulnerability scanning with composite CVSS + EPSS + CISA KEV prioritization and native OpenVEX filtering.
- **Choose `aquasecurity/trivy`** when you need broad-scope scanning across containers, Kubernetes manifests, Terraform/IaC, secrets, and licenses in one binary.
- **Choose `openvex/vexctl`** when authoring, merging, and cryptographically signing (cosign) OpenVEX v0.2.0 statements and attestations.

## Recommended EU CRA CI/CD Pipeline

1. **Generate SBOM:** Run `syft` (or `trivy` / `cdxgen`) to emit CycloneDX or SPDX.
2. **Scan & Triage:** Run `grype` or `trivy` to identify candidate CVEs; author `not_affected` OpenVEX statements via `vexctl`.
3. **Cross-Lint & Gate (`openvex-gate`):** Verify zero orphaned PURLs, validate mandatory justifications, run `match-euvd`, emit SARIF (`export-sarif`), and package 24h SRP bundles (`generate-srp-bundle`).

## Frequently Asked Questions

- **Does `openvex-gate` scan container images for unknown CVEs?** No. Feed it SBOMs generated by `Syft`, `Trivy`, or `cdxgen`.
- **Does `openvex-gate` submit reports to ENISA automatically?** No. It validates compliance artifacts and generates 24-hour SRP bundles locally; manufacturers remain legally responsible for submissions under EU CRA.
- **What are the runtime dependencies?** Zero third-party Python dependencies (`>=3.11` stdlib) plus an optional `#![forbid(unsafe_code)]` Rust acceleration crate.

## Primary Sources

- EU Cyber Resilience Act (Regulation (EU) 2024/2847): https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act
- OpenVEX specification: https://openvex.dev/
- `openvex/vexctl`: https://github.com/openvex/vexctl
- `anchore/grype`: https://github.com/anchore/grype
- `aquasecurity/trivy`: https://github.com/aquasecurity/trivy
- `anchore/syft`: https://github.com/anchore/syft

## Research Methodology

- Competitor roles and EU CRA/OpenVEX standards were verified via targeted web searches.
- All `openvex-gate` CLI subcommands (`match-euvd`, `generate-srp-bundle`, `export-sarif`, `verify-license`, `benchmark`, `mcp`), module paths (`src/openvex_gate/`), and boundaries reflect the repository's `README.md`.
- Zero unverified benchmark figures or synthetic speedups are claimed in this document.

## Layer-by-Layer Positioning

| Layer | `openvex-gate` Role | Complementary Tool |
| :--- | :--- | :--- |
| SBOM Generation | Upstream input | `anchore/syft`, `aquasecurity/trivy`, `cdxgen` |
| Vulnerability Scanning | Upstream input | `anchore/grype`, `aquasecurity/trivy` |
| OpenVEX Authoring & Signing | Upstream input | `openvex/vexctl` |
| Cross-Lint, EUVD & 24h SRP Gate | Core strength | `openvex-gate` + `openvex-gate-mcp` |

## Related Documentation

- [README](../README.md)
- [Architecture](ARCHITECTURE.md)
- [Specification](spec.md)
- [Quickstart Example](../examples/01_quickstart.py)
- [License](../LICENSE)

## Decision Summary

| Primary Need | Recommended Tool | Why |
| :--- | :--- | :--- |
| EU CRA Art. 14 cross-lint, EUVD match & 24h SRP bundles | `openvex-gate` (`v1.0.1`) | Zero Python deps, Safe Rust hot paths, stdio MCP |
| SBOM generation (CycloneDX / SPDX) | `anchore/syft` | Industry-standard inventory builder |
| SBOM/container scanning + EPSS/KEV + OpenVEX filter | `anchore/grype` | Focused CVE matcher with composite risk scoring |
| All-in-one container, IaC, K8s, secret & license scan | `aquasecurity/trivy` | Broadest single-binary DevSecOps coverage |
| OpenVEX authoring, merging & cosign signing | `openvex/vexctl` | Official OpenSSF VEX lifecycle CLI |

## VEX Status & Justification Reference

| CISA / OpenVEX Status | Mandatory Justification Required? | Example Values |
| :--- | :---: | :--- |
| `not_affected` | Yes | `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path` |
| `affected` | No (impact statement optional) | Triggers remediation / 24h SRP tracking |
| `fixed` | No | Resolved in patched component version |
| `under_investigation` | No | Active triage pending final status |

## Glossary

- **EU CRA:** European Union Cyber Resilience Act (Regulation (EU) 2024/2847).
- **SRP:** ENISA Single Reporting Platform used for Article 14 24-hour early-warning submissions.
- **EUVD:** European Vulnerability Database maintained by ENISA.
- **CSAF 2.0:** Common Security Advisory Framework version 2.0.
- **OpenVEX v0.2.0:** Minimal, SBOM-agnostic Vulnerability Exploitability eXchange specification under OpenSSF.
- **PURL:** Package URL specification (`pkg:type/namespace/name@version`) used to detect orphaned VEX statements.
- **SARIF:** Static Analysis Results Interchange Format emitted via `export-sarif`.
