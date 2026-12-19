"""Integration tests for CLI subcommands and MCP 2026-07-28 stdio server."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from openvex_gate.cli import main as cli_main
from openvex_gate.mcp_server import MCP_PROTOCOL_VERSION, handle_jsonrpc, serve_stdio


def test_cli_lint_srp_sarif_and_benchmark(
    tmp_path: Path,
    sample_cyclonedx_sbom: dict[str, Any],
    sample_csaf: dict[str, Any],
    sample_openvex: dict[str, Any],
) -> None:
    sbom_path = tmp_path / "sbom.json"
    csaf_path = tmp_path / "csaf.json"
    vex_path = tmp_path / "vex.json"
    sarif_path = tmp_path / "out.sarif"
    srp_dir = tmp_path / "srp"

    sbom_path.write_text(json.dumps(sample_cyclonedx_sbom), encoding="utf-8")
    csaf_path.write_text(json.dumps(sample_csaf), encoding="utf-8")
    vex_path.write_text(json.dumps(sample_openvex), encoding="utf-8")

    rc_lint = cli_main(
        ["lint", "--sbom", str(sbom_path), "--csaf", str(csaf_path), "--openvex", str(vex_path), "--json"]
    )
    assert rc_lint == 0

    rc_sarif = cli_main(
        ["export-sarif", "--sbom", str(sbom_path), "--openvex", str(vex_path), "--out", str(sarif_path)]
    )
    assert rc_sarif == 0
    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"

    rc_srp = cli_main(
        [
            "generate-srp-bundle",
            "--sbom",
            str(sbom_path),
            "--openvex",
            str(vex_path),
            "--out-dir",
            str(srp_dir),
        ]
    )
    assert rc_srp == 0
    assert (srp_dir / "srp_24h_early_warning.json").is_file()
    assert (srp_dir / "srp_24h_early_warning.md").is_file()

    assert cli_main(["verify-license"]) == 0
    assert cli_main(["benchmark", "--iterations", "20"]) == 0


def test_mcp_2026_07_28_handshake_and_tools(
    sample_cyclonedx_sbom: dict[str, Any],
    sample_openvex: dict[str, Any],
) -> None:
    init_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION

    list_resp = handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(tool_names) == 7
    assert "cra_lint_bundle" in tool_names

    req_lines = (
        "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "cra_lint_bundle",
                            "arguments": {"sbom": sample_cyclonedx_sbom, "openvex": sample_openvex},
                        },
                    }
                ),
            ]
        ).encode("utf-8")
        + b"\n"
    )

    out_buf = io.BytesIO()
    rc = serve_stdio(io.BytesIO(req_lines), out_buf)
    assert rc == 0
    lines = out_buf.getvalue().decode("utf-8").strip().splitlines()
    assert len(lines) == 2
    lint_payload = json.loads(json.loads(lines[1])["result"]["content"][0]["text"])
    assert lint_payload["valid"] is True
