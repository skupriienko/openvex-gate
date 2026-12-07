"""Fuzz tests for malformed JSON/PURL/SBOM inputs and MCP 4 MiB frame guard."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from cra_csaf_openvex_linter.linter import cross_check_artifacts
from cra_csaf_openvex_linter.mcp_server import MAX_MESSAGE_BYTES, handle_raw_line
from cra_csaf_openvex_linter.rust_core.fallback import parse_purl


@given(raw=st.text(min_size=0, max_size=128))
def test_fuzz_parse_purl_never_crashes(raw: str) -> None:
    try:
        res = parse_purl(raw)
        assert res.canonical.startswith("pkg:")
    except ValueError:
        pass


@given(raw_bytes=st.binary(min_size=0, max_size=512))
def test_fuzz_mcp_raw_line_never_crashes(raw_bytes: bytes) -> None:
    resp = handle_raw_line(raw_bytes)
    if resp is not None:
        assert resp.endswith(b"\n")


def test_mcp_4mib_frame_guard_blocks_oversized_payload() -> None:
    oversized = b"{" + (b" " * (MAX_MESSAGE_BYTES + 16)) + b"}"
    resp = handle_raw_line(oversized)
    assert resp is not None
    assert b"exceeds maximum allowed size" in resp


def test_fuzz_malformed_sbom_and_csaf_objects() -> None:
    report = cross_check_artifacts({"unexpected": 123}, csaf_doc={"document": "bad"}, openvex_doc={"@context": "bad"})
    assert report.valid is False
    assert report.summary["errors"] >= 3
