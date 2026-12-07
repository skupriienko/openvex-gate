"""Command-line interface for `cra-csaf-openvex-linter`."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from .euvd import fetch_euvd_live, load_euvd_snapshot, match_euvd
from .license_guard import check_license
from .linter import cross_check_artifacts
from .mcp_server import serve_stdio
from .models import EuvdEntry, LintReport
from .rust_core import get_worker_client, parse_purl, semver_matches
from .sarif import export_sarif
from .sbom import extract_sbom_components
from .srp_bundle import generate_srp_bundle, render_srp_markdown


def _load_json(path_str: str | None) -> dict[str, Any] | None:
    if not path_str:
        return None
    data = json.loads(Path(path_str).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in '{path_str}'.")
    return data


def _load_euvd_entries(snapshot_path: str | None, live: bool, cve: str | None = None) -> list[EuvdEntry]:
    if snapshot_path:
        return load_euvd_snapshot(Path(snapshot_path))
    if live:
        return fetch_euvd_live(cve_id=cve)
    return []


def _run_pipeline(args: argparse.Namespace) -> LintReport:
    sbom_doc = _load_json(getattr(args, "sbom", None))
    csaf_doc = _load_json(getattr(args, "csaf", None))
    openvex_doc = _load_json(getattr(args, "openvex", None))
    entries = _load_euvd_entries(
        getattr(args, "euvd_snapshot", None),
        bool(getattr(args, "live_euvd", False)),
    )
    base = cross_check_artifacts(sbom_doc, csaf_doc=csaf_doc, openvex_doc=openvex_doc)
    matches = match_euvd(base.sbom_components, base.vex_statements, entries) if entries else []
    return cross_check_artifacts(
        sbom_doc,
        csaf_doc=csaf_doc,
        openvex_doc=openvex_doc,
        euvd_matches=matches,
    )


def _cmd_lint(args: argparse.Namespace) -> int:
    report = _run_pipeline(args)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.valid else "FAIL"
        print(
            f"[{status}] SBOM={report.sbom_format or 'none'} "
            f"components={report.summary['sbom_components']} "
            f"errors={report.summary['errors']} warnings={report.summary['warnings']}"
        )
        for finding in report.findings:
            print(f"  - {finding.severity.upper()} {finding.rule_id} ({finding.artifact}): {finding.message}")
    return 0 if report.valid else 1


def _cmd_match_euvd(args: argparse.Namespace) -> int:
    sbom_doc = _load_json(args.sbom)
    if sbom_doc is None:
        raise ValueError("--sbom is required")
    _, components, _ = extract_sbom_components(sbom_doc)
    vex_statements = []
    if args.openvex:
        vex_report = cross_check_artifacts(None, openvex_doc=_load_json(args.openvex))
        vex_statements = vex_report.vex_statements
    entries = _load_euvd_entries(args.euvd_snapshot, args.live_euvd, args.cve)
    matches = match_euvd(components, vex_statements, entries)
    payload = {"matches_count": len(matches), "matches": [m.to_dict() for m in matches]}
    print(json.dumps(payload, indent=2))
    return 1 if any(m.exploited and m.vex_status is None for m in matches) else 0


def _cmd_generate_srp_bundle(args: argparse.Namespace) -> int:
    report = _run_pipeline(args)
    bundle = generate_srp_bundle(
        report,
        manufacturer_name=args.manufacturer,
        product_name=args.product,
        product_version=args.product_version,
        contact_email=args.contact_email,
    )
    markdown = render_srp_markdown(bundle)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "srp_24h_early_warning.json"
    md_path = out_dir / "srp_24h_early_warning.md"
    json_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(markdown, encoding="utf-8")
    print(json.dumps({"json": str(json_path), "markdown": str(md_path), "valid": report.valid}, indent=2))
    return 0


def _cmd_export_sarif(args: argparse.Namespace) -> int:
    report = _run_pipeline(args)
    sarif_doc = export_sarif(report)
    rendered = json.dumps(sarif_doc, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


def _cmd_verify_license(args: argparse.Namespace) -> int:
    status = check_license(args.token, signing_secret=args.secret, enforce=args.enforce)
    print(json.dumps(status.to_dict(), indent=2))
    return 0 if status.valid else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    client = get_worker_client()
    t0 = time.perf_counter()
    for _ in range(args.iterations):
        parse_purl("pkg:pypi/cryptography@43.0.1")
        semver_matches("43.0.1", ">=42.0.0 <44.0.0")
    elapsed = time.perf_counter() - t0
    print(
        json.dumps(
            {
                "backend": client.backend,
                "iterations": args.iterations,
                "elapsed_seconds": round(elapsed, 4),
                "ops_per_second": round((args.iterations * 2) / max(elapsed, 1e-9), 1),
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="cra-csaf-openvex-linter",
        description="EU CRA (Regulation (EU) 2024/2847) CSAF 2.0, OpenVEX v0.2.0 & ENISA EUVD/SRP Linter",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name in ("lint", "cross-check"):
        p = sub.add_parser(cmd_name, help="Lint and cross-check SBOM, CSAF 2.0, OpenVEX, and EUVD.")
        p.add_argument("--sbom", help="Path to CycloneDX 1.5/1.6 or SPDX 2.3/3.0 SBOM JSON.")
        p.add_argument("--csaf", help="Path to OASIS CSAF 2.0 JSON.")
        p.add_argument("--openvex", help="Path to OpenVEX v0.2.0 JSON.")
        p.add_argument("--euvd-snapshot", help="Path to offline ENISA EUVD JSON snapshot.")
        p.add_argument("--live-euvd", action="store_true", help="Query live euvd.enisa.europa.eu API.")
        p.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_euvd = sub.add_parser("match-euvd", help="Match SBOM components against ENISA EUVD.")
    p_euvd.add_argument("--sbom", required=True, help="Path to SBOM JSON.")
    p_euvd.add_argument("--openvex", help="Optional OpenVEX JSON for status correlation.")
    p_euvd.add_argument("--euvd-snapshot", help="Path to offline ENISA EUVD JSON snapshot.")
    p_euvd.add_argument("--live-euvd", action="store_true", help="Query live euvd.enisa.europa.eu API.")
    p_euvd.add_argument("--cve", help="Optional CVE filter for live EUVD query.")

    p_srp = sub.add_parser("generate-srp-bundle", help="Generate pre-filled 24h CRA Art. 14 ENISA SRP bundle.")
    p_srp.add_argument("--sbom", required=True)
    p_srp.add_argument("--csaf")
    p_srp.add_argument("--openvex")
    p_srp.add_argument("--euvd-snapshot")
    p_srp.add_argument("--live-euvd", action="store_true")
    p_srp.add_argument("--out-dir", default="srp-bundle")
    p_srp.add_argument("--manufacturer", default="Example EU Software GmbH")
    p_srp.add_argument("--product", default="Connected Gateway")
    p_srp.add_argument("--product-version", default="1.0.0")
    p_srp.add_argument("--contact-email", default="psirt@example.eu")

    p_sarif = sub.add_parser("export-sarif", help="Export findings as SARIF 2.1.0 JSON.")
    p_sarif.add_argument("--sbom")
    p_sarif.add_argument("--csaf")
    p_sarif.add_argument("--openvex")
    p_sarif.add_argument("--euvd-snapshot")
    p_sarif.add_argument("--out", help="Output SARIF file path (stdout if omitted).")

    p_lic = sub.add_parser("verify-license", help="Verify Community Seed / Commercial Enterprise license.")
    p_lic.add_argument("--token")
    p_lic.add_argument("--secret")
    p_lic.add_argument("--enforce", action="store_true", default=None)

    p_bench = sub.add_parser("benchmark", help="Benchmark PURL/SemVer worker throughput.")
    p_bench.add_argument("--iterations", type=int, default=200)

    sub.add_parser("mcp", help="Run MCP 2026-07-28 stdio JSON-RPC 2.0 server.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `cra-csaf-openvex-linter`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command in {"lint", "cross-check"}:
            return _cmd_lint(args)
        if args.command == "match-euvd":
            return _cmd_match_euvd(args)
        if args.command == "generate-srp-bundle":
            return _cmd_generate_srp_bundle(args)
        if args.command == "export-sarif":
            return _cmd_export_sarif(args)
        if args.command == "verify-license":
            return _cmd_verify_license(args)
        if args.command == "benchmark":
            return _cmd_benchmark(args)
        if args.command == "mcp":
            return serve_stdio()
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
