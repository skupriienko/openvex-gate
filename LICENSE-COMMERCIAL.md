# Commercial License & Community Grant (`LICENSE-COMMERCIAL.md`)

**Copyright (c) 2026 Serhii Kupriienko (`cra-csaf-openvex-linter`). All rights reserved.**

This repository operates under an **Open-Core Dual-Contour Model** combining an open-source core (**`Apache-2.0`**, [`LICENSE`](LICENSE)) with a commercial **Common Paper Software License Agreement (Version 1.0)** Cover Page and EU CRA Additional Conditions (`$169/mo` Enterprise tier).

---

## 1. Permanently Open-Source Core (`Apache-2.0`)

The following core components remain permanently free and open-source under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)), including for distribution via **PyPI**, **conda-forge**, and open-source CI pipelines:

- Local CLI commands (`cra-csaf-openvex-linter lint`, `cross-check`, `match-euvd`, `export-sarif`, `benchmark`, `verify-license`)
- Stateless PURL/SemVer parser, CycloneDX 1.5/1.6 & SPDX 2.3/3.0 SBOM extractor, OASIS CSAF 2.0 & OpenVEX v0.2.0 semantic cross-linter
- Offline ENISA EUVD snapshot matcher and SARIF 2.1.0 exporter
- Pure Safe Rust stdio subprocess worker (`rust/src/lib.rs`, `rust/src/main.rs`, `cra-csaf-worker`)

---

## 2. Common Paper Software License Agreement (v1.0) — Cover Page & Commercial Tiers

For all commercial, enterprise, and automated ENISA SRP / live EUVD CI/CD governance usage outside Section 1, this document serves as the **Cover Page** incorporating by reference the **Common Paper Software License Agreement Standard Terms Version 1.0** (`https://commonpaper.com/standards/software-license-agreement/1.0/`, the *"Standard Terms"*). In the event of any conflict, this Cover Page and the Additional Conditions in Section 3 prevail over the Standard Terms.

### 2.1 Community Seed Grant (`$0/mo`, `< 200` Employees & `< $10M` Revenue — Free)
Subject to compliance with this Agreement, Licensor grants a **no-cost Community Seed License** for self-hosted internal use of the full CLI, MCP server, and pre-filled 24h EU CRA Art. 14 ENISA SRP bundle generator (`CRA_LINTER_ENFORCE_LICENSE=0`) exclusively to:
1. Individual developers, open-source maintainers, and non-profit academic researchers; OR
2. Commercial organizations that, together with all corporate affiliates, employ **strictly fewer than 200 employees** (`< 200` total headcount) AND generate **less than $10M USD** in annual gross revenue, provided the deployment is for internal compliance/engineering use only and is **not** resold as a hosted SaaS, MSP, or multi-tenant GRC gateway.

### 2.2 Commercial Enterprise Subscription (`$169.00/mo` per Workspace / Org)
A paid commercial subscription (**`$169.00/month` per workspace/organization**, with an active `cra_live_...` token supplied via `CRA_LINTER_LICENSE_KEY` when `CRA_LINTER_ENFORCE_LICENSE=1`) is **mandatory** where ANY of the following applies:
1. **200+ Employee or $10M+ Revenue Threshold:** Customer (including parent, subsidiary, or affiliated entities) has **200 or more employees** (`>= 200`) OR **`>= $10M USD`** annual gross revenue.
2. **Production EU CRA Art. 14 SRP & Paid MCP Governance:** Production CI/CD gating of private repositories with automated 24h ENISA SRP bundle generation (`generate-srp-bundle`), live ENISA EUVD API matching, or production MCP tool execution (`cra-csaf-openvex-linter-mcp`).
3. **Commercial Multi-Tenant / Managed Hosting:** Offering `cra-csaf-openvex-linter` or its validation APIs to third parties as a hosted SaaS or embedded GRC service.

### 2.3 General Cap Amount (Limitation of Liability)
To the maximum extent permitted by applicable law, Licensor's total cumulative liability arising out of or relating to this Agreement or the Software shall not exceed the **General Cap Amount**, equal to **100% of the subscription fees actually paid by Customer to Licensor (or its Merchant-of-Record) in the twelve (12) months immediately preceding the event giving rise to liability** (or **$100.00 USD** aggregate for `$0` Community Seed or evaluation use).

---

## 3. Additional Conditions (EU CRA Non-Reliance, `"AS IS"` Disclaimer & Exclusion of Regulatory Fines)

1. **Technical Pre-Flight Aid Only (No Legal or Regulatory Guarantee):** `cra-csaf-openvex-linter` is an automated technical linter and pre-flight validation utility. A passing report (`valid: true`) does **not** constitute legal, compliance, or audit advice, nor does it guarantee acceptance of any filing by ENISA, a CSIRT, or a Market Surveillance Authority.
2. **Non-Delegable Responsibility under EU CRA (`Regulation (EU) 2024/2847`, Article 13 & Article 14):** Customer acknowledges that the manufacturer remains at all times fully and solely responsible for compliance with Regulation (EU) 2024/2847, vulnerability handling, and 24h/72h/14d ENISA SRP notifications.
3. **Warranty Disclaimer (`"AS IS"`):** THE SOFTWARE AND VALIDATION RULES ARE PROVIDED **`"AS IS"`** AND `"AS AVAILABLE"` WITHOUT WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED.
4. **Exclusion of Regulatory Fines & Consequential Damages:** IN NO EVENT SHALL LICENSOR BE LIABLE FOR ANY **ADMINISTRATIVE PENALTIES, FINES UNDER REGULATION (EU) 2024/2847 ARTICLE 64, MARKET WITHDRAWALS, AUDIT COSTS, LOST PROFITS, OR CONSEQUENTIAL DAMAGES**.

---

## 4. Attribution (`CC BY 4.0`)

The Commercial Cover Page framework in Section 2 incorporates the **Common Paper Software License Agreement Standard Terms Version 1.0** by **Common Paper, Inc.** (`https://commonpaper.com`), licensed under **CC BY 4.0** (`https://creativecommons.org/licenses/by/4.0/`).
