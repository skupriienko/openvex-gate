# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |

## Security Design

- **Zero runtime Python dependencies** (`dependencies = []`) to eliminate transitive supply-chain risk.
- **Pure Safe Rust (`#![forbid(unsafe_code)]`)** stdio worker (`cra-csaf-worker`) with no FFI/C ABI boundary (`cdylib`/`ctypes`/`pyo3` absent).
- **4 MiB stdio frame guard** on both the Rust worker and MCP `2026-07-28` server to prevent memory exhaustion.
- **Bounded HTTPS client** (`urllib.request` with `https://` scheme enforcement, `timeout=20s`, and explicit `User-Agent`).

## Reporting a Vulnerability

Please report security vulnerabilities via [GitHub Issues](https://github.com/skupriienko/cra-csaf-openvex-linter/issues) or email the maintainer listed in `pyproject.toml`. Do not disclose unpatched vulnerabilities publicly before coordination.
