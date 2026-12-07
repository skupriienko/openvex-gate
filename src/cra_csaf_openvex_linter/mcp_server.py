"""MCP 2026-07-28 stdio JSON-RPC 2.0 server for EU CRA CSAF 2.0, OpenVEX & EUVD Linter."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from .euvd import load_euvd_snapshot, match_euvd, parse_euvd_records
from .license_guard import check_license
from .linter import cross_check_artifacts
from .models import EuvdEntry
from .rust_core import parse_purl, semver_matches
from .sarif import export_sarif
from .sbom import extract_sbom_components
from .srp_bundle import generate_srp_bundle, render_srp_markdown

MCP_PROTOCOL_VERSION = "2026-07-28"
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
SERVER_NAME = "cra-csaf-openvex-linter"
SERVER_VERSION = "1.0.0"

_TOOLS: list[dict[str, Any]] = [
    {
        "name": "cra_lint_bundle",
        "description": "Lint CycloneDX/SPDX SBOM, OASIS CSAF 2.0, OpenVEX v0.2.0, and optional EUVD snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sbom": {"type": "object", "description": "CycloneDX or SPDX SBOM JSON object."},
                "csaf": {"type": "object", "description": "Optional OASIS CSAF 2.0 JSON object."},
                "openvex": {"type": "object", "description": "Optional OpenVEX v0.2.0 JSON object."},
                "euvd_snapshot": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional ENISA EUVD snapshot entries.",
                },
            },
        },
    },
    {
        "name": "cra_cross_check_vex",
        "description": "Cross-check SBOM PURLs against OpenVEX/CSAF statements to detect orphaned PURLs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sbom": {"type": "object", "description": "CycloneDX or SPDX SBOM JSON object."},
                "csaf": {"type": "object", "description": "Optional OASIS CSAF 2.0 JSON object."},
                "openvex": {"type": "object", "description": "Optional OpenVEX v0.2.0 JSON object."},
            },
            "required": ["sbom"],
        },
    },
    {
        "name": "cra_match_euvd",
        "description": "Match SBOM components against an ENISA EUVD exploited-vulnerability snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sbom": {"type": "object", "description": "CycloneDX or SPDX SBOM JSON object."},
                "euvd_snapshot": {"type": "array", "items": {"type": "object"}},
                "euvd_snapshot_path": {"type": "string"},
            },
            "required": ["sbom"],
        },
    },
    {
        "name": "cra_generate_srp_bundle",
        "description": "Generate pre-filled 24h EU CRA Art. 14 ENISA SRP bundle (JSON + Markdown).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sbom": {"type": "object"},
                "csaf": {"type": "object"},
                "openvex": {"type": "object"},
                "euvd_snapshot": {"type": "array", "items": {"type": "object"}},
                "manufacturer_name": {"type": "string"},
                "product_name": {"type": "string"},
                "product_version": {"type": "string"},
                "contact_email": {"type": "string"},
            },
            "required": ["sbom"],
        },
    },
    {
        "name": "cra_export_sarif",
        "description": "Export SBOM/CSAF/OpenVEX lint findings as SARIF 2.1.0 JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sbom": {"type": "object"},
                "csaf": {"type": "object"},
                "openvex": {"type": "object"},
            },
        },
    },
    {
        "name": "cra_parse_purl_semver",
        "description": "Parse a Package URL (PURL) and optionally evaluate a SemVer range.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "purl": {"type": "string"},
                "version": {"type": "string"},
                "range": {"type": "string"},
            },
        },
    },
    {
        "name": "cra_verify_license",
        "description": "Check Community Seed (<200 emp & <$10M) / Commercial Enterprise license status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "enforce": {"type": "boolean"},
            },
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_text_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
        "isError": is_error,
    }


def _run_lint_from_args(arguments: dict[str, Any]) -> Any:
    sbom_doc = arguments.get("sbom")
    csaf_doc = arguments.get("csaf")
    openvex_doc = arguments.get("openvex")
    euvd_raw = arguments.get("euvd_snapshot")
    euvd_path = arguments.get("euvd_snapshot_path")

    entries: list[EuvdEntry] = []
    if isinstance(euvd_path, str) and euvd_path.strip():
        entries = load_euvd_snapshot(Path(euvd_path))
    elif euvd_raw is not None:
        entries = parse_euvd_records(euvd_raw)

    base_report = cross_check_artifacts(sbom_doc, csaf_doc=csaf_doc, openvex_doc=openvex_doc)
    matches = match_euvd(base_report.sbom_components, base_report.vex_statements, entries) if entries else []
    return cross_check_artifacts(
        sbom_doc,
        csaf_doc=csaf_doc,
        openvex_doc=openvex_doc,
        euvd_matches=matches,
    )


def _dispatch_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name in {"cra_lint_bundle", "cra_cross_check_vex"}:
            report = _run_lint_from_args(arguments)
            return _tool_text_result(report.to_dict(), is_error=not report.valid)

        if name == "cra_match_euvd":
            sbom_doc = arguments.get("sbom")
            if not isinstance(sbom_doc, dict):
                return _tool_text_result({"error": "Missing required 'sbom' object."}, is_error=True)
            _, components, _ = extract_sbom_components(sbom_doc)
            euvd_path = arguments.get("euvd_snapshot_path")
            entries = (
                load_euvd_snapshot(Path(euvd_path))
                if isinstance(euvd_path, str) and euvd_path.strip()
                else parse_euvd_records(arguments.get("euvd_snapshot", []))
            )
            matches = match_euvd(components, [], entries)
            return _tool_text_result(
                {"matches_count": len(matches), "matches": [m.to_dict() for m in matches]}
            )

        if name == "cra_generate_srp_bundle":
            report = _run_lint_from_args(arguments)
            bundle = generate_srp_bundle(
                report,
                manufacturer_name=str(arguments.get("manufacturer_name") or "Manufacturer (Pending Entry)"),
                product_name=str(arguments.get("product_name") or "Digital Product (Pending Entry)"),
                product_version=str(arguments.get("product_version") or "1.0.0"),
                contact_email=str(arguments.get("contact_email") or "security@example.com"),
            )
            return _tool_text_result(
                {"bundle": bundle, "markdown": render_srp_markdown(bundle)}
            )

        if name == "cra_export_sarif":
            report = _run_lint_from_args(arguments)
            return _tool_text_result(export_sarif(report))

        if name == "cra_parse_purl_semver":
            out: dict[str, Any] = {}
            if isinstance(arguments.get("purl"), str):
                out["purl"] = parse_purl(arguments["purl"]).to_dict()
            if isinstance(arguments.get("version"), str) and isinstance(arguments.get("range"), str):
                out["semver_matched"] = semver_matches(arguments["version"], arguments["range"])
            return _tool_text_result(out)

        if name == "cra_verify_license":
            status = check_license(
                arguments.get("token"),
                enforce=arguments.get("enforce"),
            )
            return _tool_text_result(status.to_dict(), is_error=not status.valid)

        return _tool_text_result({"error": f"Unknown tool: {name}"}, is_error=True)
    except (OSError, ValueError) as exc:
        return _tool_text_result({"error": str(exc)}, is_error=True)


def handle_jsonrpc(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 request dict and return response dict (or None)."""
    req_id = request.get("id")
    method = request.get("method")
    if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _jsonrpc_error(req_id, -32600, "Invalid Request: expected jsonrpc='2.0' and string method.")

    params = request.get("params")
    if params is None:
        params_dict: dict[str, Any] = {}
    elif isinstance(params, dict):
        params_dict = params
    else:
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object.")

    if method.startswith("notifications/"):
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": _TOOLS})

    if method == "tools/call":
        tool_name = params_dict.get("name")
        arguments = params_dict.get("arguments", {})
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid tools/call params: expected 'name' and 'arguments'.")
        if tool_name not in {t["name"] for t in _TOOLS}:
            return _jsonrpc_error(req_id, -32601, f"Tool not found: {tool_name}")
        return _jsonrpc_result(req_id, _dispatch_tool(tool_name, arguments))

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def handle_raw_line(raw_line: bytes) -> bytes | None:
    """Process a single raw UTF-8 JSON-RPC line with strict 4 MiB guard."""
    if len(raw_line) > MAX_MESSAGE_BYTES:
        err = _jsonrpc_error(None, -32600, f"Message exceeds maximum allowed size of {MAX_MESSAGE_BYTES} bytes.")
        return (json.dumps(err) + "\n").encode("utf-8")

    stripped = raw_line.strip()
    if not stripped:
        return None

    try:
        parsed = json.loads(stripped.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
        return (json.dumps(err) + "\n").encode("utf-8")

    if not isinstance(parsed, dict):
        err = _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")
        return (json.dumps(err) + "\n").encode("utf-8")

    resp = handle_jsonrpc(parsed)
    if resp is None:
        return None
    return (json.dumps(resp) + "\n").encode("utf-8")


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Run the MCP stdio JSON-RPC 2.0 loop until EOF."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer

    while True:
        raw_line = in_stream.readline(MAX_MESSAGE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_MESSAGE_BYTES and not raw_line.endswith(b"\n"):
            while True:
                chunk = in_stream.read(65536)
                if not chunk or b"\n" in chunk:
                    break
        response_bytes = handle_raw_line(raw_line)
        if response_bytes is not None:
            out_stream.write(response_bytes)
            out_stream.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `cra-csaf-openvex-linter-mcp`."""
    _ = argv
    return serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
