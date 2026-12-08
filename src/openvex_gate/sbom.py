"""CycloneDX 1.5/1.6 and SPDX 2.3/3.0 SBOM parser and PURL extractor."""

from __future__ import annotations

from typing import Any

from .models import Finding, SbomComponent
from .rust_core import parse_purl


def _extract_cyclonedx(doc: dict[str, Any]) -> tuple[str, list[SbomComponent], list[Finding]]:
    spec_version = str(doc.get("specVersion", "unknown"))
    fmt = f"CycloneDX-{spec_version}"
    findings: list[Finding] = []
    components: list[SbomComponent] = []

    if spec_version not in {"1.4", "1.5", "1.6"}:
        findings.append(
            Finding(
                rule_id="CRA-SBOM-002",
                severity="warning",
                message=f"CycloneDX specVersion '{spec_version}' is outside recommended 1.5/1.6.",
                artifact="sbom",
                pointer="$.specVersion",
            )
        )

    raw_items: list[tuple[str, dict[str, Any]]] = []
    meta_comp = doc.get("metadata", {}).get("component") if isinstance(doc.get("metadata"), dict) else None
    if isinstance(meta_comp, dict):
        raw_items.append(("$.metadata.component", meta_comp))

    def _walk(items: Any, base_ptr: str) -> None:
        if not isinstance(items, list):
            return
        for idx, item in enumerate(items):
            if isinstance(item, dict):
                ptr = f"{base_ptr}[{idx}]"
                raw_items.append((ptr, item))
                if "components" in item:
                    _walk(item.get("components"), f"{ptr}.components")

    _walk(doc.get("components", []), "$.components")

    for ptr, item in raw_items:
        name = str(item.get("name", "")).strip()
        version = str(item["version"]).strip() if item.get("version") is not None else None
        raw_purl = str(item["purl"]).strip() if item.get("purl") else None
        bom_ref = str(item["bom-ref"]).strip() if item.get("bom-ref") else None
        canonical_purl: str | None = None

        if raw_purl:
            try:
                parsed = parse_purl(raw_purl)
                canonical_purl = parsed.canonical
                if version is None and parsed.version is not None:
                    version = parsed.version
            except ValueError as exc:
                findings.append(
                    Finding(
                        rule_id="CRA-PURL-001",
                        severity="error",
                        message=f"Invalid PURL '{raw_purl}': {exc}",
                        artifact="sbom",
                        pointer=f"{ptr}.purl",
                        purl=raw_purl,
                    )
                )
        else:
            findings.append(
                Finding(
                    rule_id="CRA-SBOM-003",
                    severity="warning",
                    message=f"Component '{name or ptr}' lacks a PURL identifier.",
                    artifact="sbom",
                    pointer=ptr,
                )
            )

        components.append(
            SbomComponent(
                name=name or (canonical_purl or "unknown"),
                version=version,
                purl=raw_purl,
                canonical_purl=canonical_purl,
                bom_ref=bom_ref,
                sbom_format=fmt,
            )
        )

    return fmt, components, findings


def _extract_spdx_purl_from_package(pkg: dict[str, Any]) -> str | None:
    ext_refs = pkg.get("externalRefs")
    if isinstance(ext_refs, list):
        for ref in ext_refs:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl" and ref.get("referenceLocator"):
                return str(ref["referenceLocator"]).strip()
    ext_ids = pkg.get("externalIdentifier")
    if isinstance(ext_ids, list):
        for eid in ext_ids:
            if (
                isinstance(eid, dict)
                and eid.get("externalIdentifierType") in {"packageUrl", "purl"}
                and eid.get("identifier")
            ):
                return str(eid["identifier"]).strip()
    return None


def _extract_spdx(doc: dict[str, Any]) -> tuple[str, list[SbomComponent], list[Finding]]:
    spdx_ver = str(doc.get("spdxVersion", "SPDX-3.0"))
    fmt = spdx_ver if spdx_ver.startswith("SPDX-") else f"SPDX-{spdx_ver}"
    findings: list[Finding] = []
    components: list[SbomComponent] = []

    if isinstance(doc.get("packages"), list):
        pkg_entries: list[tuple[str, dict[str, Any]]] = [
            (f"$.packages[{i}]", p) for i, p in enumerate(doc["packages"]) if isinstance(p, dict)
        ]
    elif isinstance(doc.get("@graph"), list):
        pkg_entries = [
            (f"$.@graph[{i}]", p)
            for i, p in enumerate(doc["@graph"])
            if isinstance(p, dict) and str(p.get("type", p.get("@type", ""))).endswith("Package")
        ]
    else:
        pkg_entries = []

    for ptr, pkg in pkg_entries:
        name = str(pkg.get("name", "")).strip()
        version_raw = pkg.get("versionInfo", pkg.get("packageVersion"))
        version = str(version_raw).strip() if version_raw is not None else None
        raw_purl = _extract_spdx_purl_from_package(pkg)
        bom_ref = str(pkg.get("SPDXID", pkg.get("spdxId", ""))).strip() or None
        canonical_purl: str | None = None

        if raw_purl:
            try:
                parsed = parse_purl(raw_purl)
                canonical_purl = parsed.canonical
                if version is None and parsed.version is not None:
                    version = parsed.version
            except ValueError as exc:
                findings.append(
                    Finding(
                        rule_id="CRA-PURL-001",
                        severity="error",
                        message=f"Invalid PURL '{raw_purl}': {exc}",
                        artifact="sbom",
                        pointer=ptr,
                        purl=raw_purl,
                    )
                )
        else:
            findings.append(
                Finding(
                    rule_id="CRA-SBOM-003",
                    severity="warning",
                    message=f"SPDX package '{name or ptr}' lacks a PURL externalRef.",
                    artifact="sbom",
                    pointer=ptr,
                )
            )

        components.append(
            SbomComponent(
                name=name or (canonical_purl or "unknown"),
                version=version,
                purl=raw_purl,
                canonical_purl=canonical_purl,
                bom_ref=bom_ref,
                sbom_format=fmt,
            )
        )

    return fmt, components, findings


def extract_sbom_components(doc: dict[str, Any]) -> tuple[str, list[SbomComponent], list[Finding]]:
    """Detect SBOM format (CycloneDX 1.5/1.6 or SPDX 2.3/3.0) and extract components."""
    if not isinstance(doc, dict):
        return (
            "unknown",
            [],
            [
                Finding(
                    rule_id="CRA-SBOM-001",
                    severity="error",
                    message="SBOM document must be a JSON object.",
                    artifact="sbom",
                )
            ],
        )

    if doc.get("bomFormat") == "CycloneDX" or "specVersion" in doc:
        return _extract_cyclonedx(doc)
    if "spdxVersion" in doc or "@graph" in doc or "SPDXID" in doc:
        return _extract_spdx(doc)

    return (
        "unknown",
        [],
        [
            Finding(
                rule_id="CRA-SBOM-001",
                severity="error",
                message="Unrecognized SBOM format; expected CycloneDX 1.5/1.6 or SPDX 2.3/3.0.",
                artifact="sbom",
            )
        ],
    )
