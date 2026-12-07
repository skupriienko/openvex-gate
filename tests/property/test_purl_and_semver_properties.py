"""Property-based tests for PURL canonicalization and SemVer ordering invariants."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from cra_csaf_openvex_linter.rust_core.fallback import parse_purl, semver_matches

_SAFE_IDENT = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=16).filter(
    lambda s: not s.startswith("-") and not s.endswith("-")
)


@given(
    ptype=st.sampled_from(["pypi", "npm", "maven", "cargo", "generic"]),
    name=_SAFE_IDENT,
    major=st.integers(min_value=0, max_value=99),
    minor=st.integers(min_value=0, max_value=99),
    patch=st.integers(min_value=0, max_value=99),
)
def test_purl_roundtrip_idempotence(ptype: str, name: str, major: int, minor: int, patch: int) -> None:
    raw = f"pkg:{ptype.upper()}/{name}@{major}.{minor}.{patch}?qual=1#sub"
    first = parse_purl(raw)
    second = parse_purl(first.canonical)
    assert first.canonical == second.canonical
    assert first.ptype == ptype
    assert first.version == f"{major}.{minor}.{patch}"


@given(
    major=st.integers(min_value=1, max_value=50),
    minor=st.integers(min_value=0, max_value=50),
    patch=st.integers(min_value=0, max_value=50),
)
def test_semver_caret_and_exact_invariant(major: int, minor: int, patch: int) -> None:
    ver = f"{major}.{minor}.{patch}"
    assert semver_matches(ver, f"={ver}") is True
    assert semver_matches(ver, f"^{major}.0.0") is True
    assert semver_matches(f"{major + 1}.0.0", f"^{major}.0.0") is False
