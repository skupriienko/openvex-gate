"""OASIS CSAF 2.0 & OpenVEX v0.2.0 semantic cross-linter."""

from __future__ import annotations

from typing import Any

from .models import (
    CSAF_EXCLUSIVE_STATUS_GROUPS,
    CSAF_TLP_LABELS,
    OPENVEX_JUSTIFICATIONS,
    OPENVEX_STATUSES,
    EuvdMatch,
    Finding,
    LintReport,
    SbomComponent,
    VexStatement,
)
from .rust_core import parse_purl
from .sbom import extract_sbom_components

_CSAF_TO_VEX_STATUS: dict[str, str] = {
    "known_affected": "affected",
    "first_affected": "affected",
    "last_affected": "affected",
    "known_not_affected": "not_affected",
    "fixed": "fixed",
    "under_investigation": "under_investigation",
}


def _collect_csaf_product_purls(product_tree: Any) -> tuple[dict[str, str], list[Finding]]:
    pid_to_purl: dict[str, str] = {}
    findings: list[Finding] = []
    if not isinstance(product_tree, dict):
        return pid_to_purl, findings

    def _register(pid: Any, helper: Any, ptr: str) -> None:
        if not isinstance(pid, str) or not pid.strip():
            return
        if isinstance(helper, dict) and helper.get("purl"):
            raw_purl = str(helper["purl"]).strip()
            try:
                pid_to_purl[pid.strip()] = parse_purl(raw_purl).canonical
            except ValueError as exc:
                findings.append(
                    Finding(
                        rule_id="CRA-PURL-001",
                        severity="error",
                        message=f"Invalid CSAF product PURL '{raw_purl}': {exc}",
                        artifact="csaf",
                        pointer=ptr,
                        purl=raw_purl,
                    )
                )

    def _walk_branches(branches: Any, ptr: str) -> None:
        if not isinstance(branches, list):
            return
        for idx, branch in enumerate(branches):
            if not isinstance(branch, dict):
                continue
            b_ptr = f"{ptr}[{idx}]"
            prod = branch.get("product")
            if isinstance(prod, dict):
                _register(prod.get("product_id"), prod.get("product_identification_helper"), f"{b_ptr}.product")
            if "branches" in branch:
                _walk_branches(branch.get("branches"), f"{b_ptr}.branches")

    _walk_branches(product_tree.get("branches"), "$.product_tree.branches")

    full_names = product_tree.get("full_product_names")
    if isinstance(full_names, list):
        for idx, prod in enumerate(full_names):
            if isinstance(prod, dict):
                _register(
                    prod.get("product_id"),
                    prod.get("product_identification_helper"),
                    f"$.product_tree.full_product_names[{idx}]",
                )

    return pid_to_purl, findings


def lint_csaf_document(doc: dict[str, Any]) -> tuple[list[VexStatement], set[str], list[Finding]]:
    """Validate an OASIS CSAF 2.0 JSON document and extract normalized statements."""
    findings: list[Finding] = []
    statements: list[VexStatement] = []
    referenced_purls: set[str] = set()

    if not isinstance(doc, dict):
        return (
            statements,
            referenced_purls,
            [
                Finding(
                    rule_id="CRA-CSAF-001",
                    severity="error",
                    message="CSAF document must be a JSON object.",
                    artifact="csaf",
                )
            ],
        )

    header = doc.get("document")
    if not isinstance(header, dict):
        findings.append(
            Finding(
                rule_id="CRA-CSAF-001",
                severity="error",
                message="CSAF document missing required 'document' header object.",
                artifact="csaf",
                pointer="$.document",
            )
        )
        return statements, referenced_purls, findings

    if str(header.get("csaf_version", "")) != "2.0":
        findings.append(
            Finding(
                rule_id="CRA-CSAF-002",
                severity="error",
                message=f"Unsupported CSAF version '{header.get('csaf_version')}'; expected '2.0'.",
                artifact="csaf",
                pointer="$.document.csaf_version",
            )
        )

    for req_field in ("category", "title", "publisher", "tracking"):
        if not header.get(req_field):
            findings.append(
                Finding(
                    rule_id="CRA-CSAF-003",
                    severity="error",
                    message=f"CSAF document header missing required field '{req_field}'.",
                    artifact="csaf",
                    pointer=f"$.document.{req_field}",
                )
            )

    dist_obj = header.get("distribution")
    tlp_label = (
        dist_obj.get("tlp", {}).get("label")
        if isinstance(dist_obj, dict) and isinstance(dist_obj.get("tlp"), dict)
        else None
    )
    if tlp_label is not None and str(tlp_label).upper() not in CSAF_TLP_LABELS:
        findings.append(
            Finding(
                rule_id="CRA-CSAF-004",
                severity="error",
                message=f"Invalid CSAF TLP label '{tlp_label}'.",
                artifact="csaf",
                pointer="$.document.distribution.tlp.label",
            )
        )

    pid_to_purl, tree_findings = _collect_csaf_product_purls(doc.get("product_tree"))
    findings.extend(tree_findings)

    vulns = doc.get("vulnerabilities", [])
    if not isinstance(vulns, list):
        findings.append(
            Finding(
                rule_id="CRA-CSAF-005",
                severity="error",
                message="CSAF 'vulnerabilities' must be a list.",
                artifact="csaf",
                pointer="$.vulnerabilities",
            )
        )
        return statements, referenced_purls, findings

    for v_idx, vuln in enumerate(vulns):
        if not isinstance(vuln, dict):
            continue
        v_ptr = f"$.vulnerabilities[{v_idx}]"
        cve_id = str(vuln.get("cve") or "").strip()
        if not cve_id and isinstance(vuln.get("ids"), list) and vuln["ids"]:
            first_id = vuln["ids"][0]
            if isinstance(first_id, dict):
                cve_id = str(first_id.get("text") or "").strip()
        if not cve_id:
            cve_id = f"CSAF-VULN-{v_idx}"

        prod_status = vuln.get("product_status")
        if not isinstance(prod_status, dict):
            continue

        for left_key, right_key in CSAF_EXCLUSIVE_STATUS_GROUPS:
            left_set = set(prod_status.get(left_key, []) or [])
            right_set = set(prod_status.get(right_key, []) or [])
            overlap = sorted(left_set & right_set)
            if overlap:
                findings.append(
                    Finding(
                        rule_id="CRA-CSAF-006",
                        severity="error",
                        message=(
                            f"Disjointness violation in {cve_id}: product(s) {overlap} "
                            f"appear in both '{left_key}' and '{right_key}'."
                        ),
                        artifact="csaf",
                        pointer=f"{v_ptr}.product_status",
                        cve_id=cve_id,
                    )
                )

        flag_labels: set[str] = set()
        for flag in vuln.get("flags", []) or []:
            if isinstance(flag, dict) and flag.get("label"):
                flag_labels.add(str(flag["label"]).strip())

        has_remediation = bool(vuln.get("remediations"))

        for status_key, pids in prod_status.items():
            if not isinstance(pids, list):
                continue
            vex_status = _CSAF_TO_VEX_STATUS.get(status_key)
            if vex_status is None:
                continue
            resolved_purls: list[str] = []
            for pid in pids:
                if isinstance(pid, str) and pid in pid_to_purl:
                    p = pid_to_purl[pid]
                    resolved_purls.append(p)
                    referenced_purls.add(p)

            if status_key == "known_not_affected" and not flag_labels:
                findings.append(
                    Finding(
                        rule_id="CRA-CSAF-007",
                        severity="warning",
                        message=f"CSAF {cve_id} marks products 'known_not_affected' without justification flags.",
                        artifact="csaf",
                        pointer=f"{v_ptr}.flags",
                        cve_id=cve_id,
                    )
                )

            if status_key == "known_affected" and not has_remediation:
                findings.append(
                    Finding(
                        rule_id="CRA-CSAF-008",
                        severity="warning",
                        message=f"CSAF {cve_id} marks products 'known_affected' without remediations.",
                        artifact="csaf",
                        pointer=f"{v_ptr}.remediations",
                        cve_id=cve_id,
                    )
                )

            statements.append(
                VexStatement(
                    vulnerability_id=cve_id,
                    status=vex_status,
                    products=tuple(resolved_purls),
                    justification=sorted(flag_labels)[0] if flag_labels else None,
                    action_statement="remediation_provided" if has_remediation else None,
                    source_format="csaf-2.0",
                )
            )

    return statements, referenced_purls, findings


def lint_openvex_document(doc: dict[str, Any]) -> tuple[list[VexStatement], set[str], list[Finding]]:
    """Validate an OpenVEX v0.2.0 JSON document and extract normalized statements."""
    findings: list[Finding] = []
    statements: list[VexStatement] = []
    referenced_purls: set[str] = set()

    if not isinstance(doc, dict):
        return (
            statements,
            referenced_purls,
            [
                Finding(
                    rule_id="CRA-VEX-001",
                    severity="error",
                    message="OpenVEX document must be a JSON object.",
                    artifact="openvex",
                )
            ],
        )

    ctx = str(doc.get("@context", ""))
    if "openvex" not in ctx.lower():
        findings.append(
            Finding(
                rule_id="CRA-VEX-001",
                severity="error",
                message="OpenVEX '@context' must reference OpenVEX schema (e.g. https://openvex.dev/ns/v0.2.0).",
                artifact="openvex",
                pointer="$.@context",
            )
        )

    for req_field in ("@id", "author", "timestamp"):
        if not doc.get(req_field):
            findings.append(
                Finding(
                    rule_id="CRA-VEX-002",
                    severity="error",
                    message=f"OpenVEX document missing required field '{req_field}'.",
                    artifact="openvex",
                    pointer=f"$.{req_field}",
                )
            )

    raw_stmts = doc.get("statements")
    if not isinstance(raw_stmts, list):
        findings.append(
            Finding(
                rule_id="CRA-VEX-003",
                severity="error",
                message="OpenVEX 'statements' must be a list.",
                artifact="openvex",
                pointer="$.statements",
            )
        )
        return statements, referenced_purls, findings

    seen_pair_status: dict[tuple[str, str], str] = {}

    for idx, stmt in enumerate(raw_stmts):
        if not isinstance(stmt, dict):
            continue
        s_ptr = f"$.statements[{idx}]"
        vuln_obj = stmt.get("vulnerability")
        if isinstance(vuln_obj, dict):
            vuln_id = str(vuln_obj.get("name") or vuln_obj.get("@id") or "").strip()
        elif isinstance(vuln_obj, str):
            vuln_id = vuln_obj.strip()
        else:
            vuln_id = ""

        if not vuln_id:
            findings.append(
                Finding(
                    rule_id="CRA-VEX-004",
                    severity="error",
                    message="OpenVEX statement missing vulnerability identifier.",
                    artifact="openvex",
                    pointer=f"{s_ptr}.vulnerability",
                )
            )
            vuln_id = f"VEX-STMT-{idx}"

        status = str(stmt.get("status") or "").strip()
        if status not in OPENVEX_STATUSES:
            findings.append(
                Finding(
                    rule_id="CRA-VEX-005",
                    severity="error",
                    message=f"Invalid OpenVEX status '{status}' for {vuln_id}.",
                    artifact="openvex",
                    pointer=f"{s_ptr}.status",
                    cve_id=vuln_id,
                )
            )

        justification = str(stmt.get("justification")).strip() if stmt.get("justification") else None
        action_statement = str(stmt.get("action_statement")).strip() if stmt.get("action_statement") else None
        impact_statement = str(stmt.get("impact_statement")).strip() if stmt.get("impact_statement") else None

        if status == "not_affected" and (
            justification is None or justification not in OPENVEX_JUSTIFICATIONS
        ):
            findings.append(
                Finding(
                    rule_id="CRA-VEX-006",
                    severity="error",
                    message=(
                        f"OpenVEX {vuln_id} has status 'not_affected' without a valid "
                        f"justification enum ({sorted(OPENVEX_JUSTIFICATIONS)})."
                    ),
                    artifact="openvex",
                    pointer=f"{s_ptr}.justification",
                    cve_id=vuln_id,
                )
            )

        if status == "affected" and not action_statement:
            findings.append(
                Finding(
                    rule_id="CRA-VEX-007",
                    severity="error",
                    message=f"OpenVEX {vuln_id} has status 'affected' without mandatory 'action_statement'.",
                    artifact="openvex",
                    pointer=f"{s_ptr}.action_statement",
                    cve_id=vuln_id,
                )
            )

        products_raw = stmt.get("products", [])
        stmt_purls: list[str] = []
        if isinstance(products_raw, list):
            for p_idx, prod in enumerate(products_raw):
                raw_purl: str | None = None
                if isinstance(prod, str):
                    raw_purl = prod.strip()
                elif isinstance(prod, dict):
                    ident = prod.get("identifiers")
                    if isinstance(ident, dict) and ident.get("purl"):
                        raw_purl = str(ident["purl"]).strip()
                    elif isinstance(prod.get("@id"), str) and prod["@id"].startswith("pkg:"):
                        raw_purl = prod["@id"].strip()

                if raw_purl:
                    try:
                        canon = parse_purl(raw_purl).canonical
                        stmt_purls.append(canon)
                        referenced_purls.add(canon)
                        pair = (vuln_id.upper(), canon)
                        prev = seen_pair_status.get(pair)
                        if prev is not None and prev != status:
                            findings.append(
                                Finding(
                                    rule_id="CRA-VEX-008",
                                    severity="error",
                                    message=(
                                        f"Conflicting OpenVEX statuses for {vuln_id} on {canon}: "
                                        f"'{prev}' vs '{status}'."
                                    ),
                                    artifact="openvex",
                                    pointer=s_ptr,
                                    purl=canon,
                                    cve_id=vuln_id,
                                )
                            )
                        else:
                            seen_pair_status[pair] = status
                    except ValueError as exc:
                        findings.append(
                            Finding(
                                rule_id="CRA-PURL-001",
                                severity="error",
                                message=f"Invalid OpenVEX product PURL '{raw_purl}': {exc}",
                                artifact="openvex",
                                pointer=f"{s_ptr}.products[{p_idx}]",
                                purl=raw_purl,
                                cve_id=vuln_id,
                            )
                        )

        statements.append(
            VexStatement(
                vulnerability_id=vuln_id,
                status=status,
                products=tuple(stmt_purls),
                justification=justification,
                action_statement=action_statement,
                impact_statement=impact_statement,
                source_format="openvex-0.2.0",
            )
        )

    return statements, referenced_purls, findings


def cross_check_artifacts(
    sbom_doc: dict[str, Any] | None,
    *,
    csaf_doc: dict[str, Any] | None = None,
    openvex_doc: dict[str, Any] | None = None,
    euvd_matches: list[EuvdMatch] | None = None,
) -> LintReport:
    """Cross-lint SBOM, CSAF 2.0, OpenVEX v0.2.0, and ENISA EUVD matches."""
    findings: list[Finding] = []
    sbom_format: str | None = None
    components: list[SbomComponent] = []

    if sbom_doc is not None:
        sbom_format, components, sbom_findings = extract_sbom_components(sbom_doc)
        findings.extend(sbom_findings)

    all_statements: list[VexStatement] = []
    referenced_purls: set[str] = set()

    if csaf_doc is not None:
        csaf_stmts, csaf_purls, csaf_findings = lint_csaf_document(csaf_doc)
        all_statements.extend(csaf_stmts)
        referenced_purls.update(csaf_purls)
        findings.extend(csaf_findings)

    if openvex_doc is not None:
        vex_stmts, vex_purls, vex_findings = lint_openvex_document(openvex_doc)
        all_statements.extend(vex_stmts)
        referenced_purls.update(vex_purls)
        findings.extend(vex_findings)

    sbom_purls = {c.canonical_purl for c in components if c.canonical_purl}
    sbom_base_purls = {p.split("@", 1)[0] for p in sbom_purls}

    orphaned_purls: list[str] = []
    if sbom_doc is not None:
        for ref_purl in sorted(referenced_purls):
            ref_base = ref_purl.split("@", 1)[0]
            if ref_purl not in sbom_purls and ref_base not in sbom_base_purls:
                orphaned_purls.append(ref_purl)
                findings.append(
                    Finding(
                        rule_id="CRA-ORPHAN-001",
                        severity="error",
                        message=f"Orphaned PURL '{ref_purl}' referenced in CSAF/OpenVEX is absent from SBOM.",
                        artifact="cross-check",
                        purl=ref_purl,
                    )
                )

    matches = list(euvd_matches) if euvd_matches is not None else []
    for m in matches:
        if m.exploited and m.vex_status is None:
            findings.append(
                Finding(
                    rule_id="CRA-EUVD-001",
                    severity="error",
                    message=(
                        f"Actively exploited ENISA EUVD vulnerability {m.euvd_id} "
                        f"({m.cve_id or 'no-CVE'}) on '{m.matched_purl or 'SBOM'}' lacks VEX/CSAF coverage."
                    ),
                    artifact="euvd",
                    purl=m.matched_purl,
                    cve_id=m.cve_id,
                )
            )

    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    notes = sum(1 for f in findings if f.severity == "note")

    return LintReport(
        valid=(errors == 0),
        findings=findings,
        sbom_format=sbom_format,
        sbom_components=components,
        vex_statements=all_statements,
        orphaned_purls=orphaned_purls,
        euvd_matches=matches,
        summary={
            "errors": errors,
            "warnings": warnings,
            "notes": notes,
            "sbom_components": len(components),
            "vex_statements": len(all_statements),
            "orphaned_purls": len(orphaned_purls),
            "euvd_matches": len(matches),
        },
    )
