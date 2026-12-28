"""Pure Safe Rust stdio worker IPC with automatic Python fallback."""

from __future__ import annotations

from .fallback import ParsedPurl, SemVer, parse_semver
from .worker import RustWorkerClient, find_worker_binary

_DEFAULT_CLIENT: RustWorkerClient | None = None


def get_worker_client() -> RustWorkerClient:
    """Return a shared persistent `RustWorkerClient` instance."""
    global _DEFAULT_CLIENT
    if _DEFAULT_CLIENT is None:
        _DEFAULT_CLIENT = RustWorkerClient()
    return _DEFAULT_CLIENT


def parse_purl(raw: str) -> ParsedPurl:
    """Parse and canonicalize a Package URL using the Rust worker or Python fallback."""
    return get_worker_client().parse_purl(raw)


def semver_matches(version: str, range_expr: str) -> bool:
    """Check whether `version` satisfies `range_expr` using Rust worker or Python fallback."""
    return get_worker_client().semver_matches(version, range_expr)


__all__ = [
    "ParsedPurl",
    "RustWorkerClient",
    "SemVer",
    "find_worker_binary",
    "get_worker_client",
    "parse_purl",
    "parse_semver",
    "semver_matches",
]
