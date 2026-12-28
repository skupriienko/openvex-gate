# Usage & Examples

## CLI Quick Reference

```bash
# 1. Cross-lint SBOM + CSAF 2.0 + OpenVEX v0.2.0 + offline EUVD snapshot
openvex-gate lint \
  --sbom sbom.json \
  --csaf csaf.json \
  --openvex vex.json \
  --euvd-snapshot euvd.json \
  --json

# 2. Generate pre-filled 24h EU CRA Art. 14 ENISA SRP bundle (JSON + Markdown)
openvex-gate generate-srp-bundle \
  --sbom sbom.json \
  --openvex vex.json \
  --euvd-snapshot euvd.json \
  --out-dir ./srp-bundle \
  --manufacturer "Acme EU GmbH" \
  --product "Industrial Gateway" \
  --product-version "2.1.0" \
  --contact-email "psirt@example.com"

# 3. Export SARIF 2.1.0 for GitHub Code Scanning
openvex-gate export-sarif --sbom sbom.json --openvex vex.json --out results.sarif

# 4. Run MCP 2026-07-28 stdio server
openvex-gate-mcp
```

## Runnable Examples

- `examples/01_quickstart.py` — Minimal CycloneDX + OpenVEX cross-lint.
- `examples/02_real_world_pipeline.py` — SPDX + EUVD matching + 24h ENISA SRP bundle + SARIF 2.1.0.
- `examples/03_edge_cases_and_benchmark.py` — Orphaned PURL / CSAF disjointness detection + Rust worker benchmark.
