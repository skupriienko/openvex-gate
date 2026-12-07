"""Persistent stdio JSON-line subprocess IPC client for `cra-csaf-worker`."""

from __future__ import annotations

import atexit
import json
import os
import shutil
import subprocess  # nosec B404
import threading
from pathlib import Path
from typing import Any

from .fallback import ParsedPurl
from .fallback import parse_purl as py_parse_purl
from .fallback import semver_matches as py_semver_matches

_WORKER_BINARY_NAME = "cra-csaf-worker"


def find_worker_binary() -> Path | None:
    """Locate the compiled Safe Rust `cra-csaf-worker` binary if available."""
    env_bin = os.environ.get("CRA_CSAF_WORKER_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate

    repo_root = Path(__file__).resolve().parents[3]
    for rel in (
        repo_root / "rust" / "target" / "release" / _WORKER_BINARY_NAME,
        repo_root / "rust" / "target" / "debug" / _WORKER_BINARY_NAME,
    ):
        if rel.is_file() and os.access(rel, os.X_OK):
            return rel

    which_bin = shutil.which(_WORKER_BINARY_NAME)
    if which_bin:
        return Path(which_bin)
    return None


class RustWorkerClient:
    """Thread-safe persistent JSON-line stdio client with pure-Python fallback."""

    def __init__(self, binary_path: Path | None = None, *, use_worker: bool = True) -> None:
        self._binary_path = binary_path if binary_path is not None else find_worker_binary()
        self._use_worker = use_worker and (self._binary_path is not None)
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._seq = 0
        atexit.register(self.close)

    @property
    def backend(self) -> str:
        """Return active backend identifier (`rust_worker` or `python_fallback`)."""
        if self._use_worker and self._binary_path is not None:
            return "rust_worker"
        return "python_fallback"

    def _ensure_started(self) -> subprocess.Popen[str] | None:
        if not self._use_worker or self._binary_path is None:
            return None
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        self._proc = subprocess.Popen(  # noqa: S603  # nosec B603
            [str(self._binary_path), "--worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        return self._proc

    def _call(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            proc = self._ensure_started()
            if proc is None or proc.stdin is None or proc.stdout is None:
                return None
            self._seq += 1
            req = dict(payload)
            req["id"] = self._seq
            try:
                proc.stdin.write(json.dumps(req, separators=(",", ":")) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                if not line:
                    self._use_worker = False
                    return None
                parsed: dict[str, Any] = json.loads(line)
                return parsed
            except (OSError, ValueError):
                self._use_worker = False
                return None

    def ping(self) -> dict[str, Any]:
        """Ping the Rust worker or report Python fallback status."""
        resp = self._call({"op": "ping"})
        if resp is not None and resp.get("ok"):
            result: dict[str, Any] = resp["result"]
            return {"backend": "rust_worker", **result}
        return {"backend": "python_fallback", "status": "pong", "version": "1.0.0"}

    def parse_purl(self, raw: str) -> ParsedPurl:
        """Parse a Package URL via Rust worker or Python fallback."""
        resp = self._call({"op": "parse_purl", "purl": raw})
        if resp is not None:
            if not resp.get("ok"):
                raise ValueError(str(resp.get("error", "Invalid PURL")))
            r = resp["result"]
            return ParsedPurl(
                ptype=str(r["type"]),
                namespace=r.get("namespace"),
                name=str(r["name"]),
                version=r.get("version"),
                canonical=str(r["canonical"]),
            )
        return py_parse_purl(raw)

    def semver_matches(self, version: str, range_expr: str) -> bool:
        """Evaluate SemVer range via Rust worker or Python fallback."""
        resp = self._call({"op": "semver_matches", "version": version, "range": range_expr})
        if resp is not None:
            if not resp.get("ok"):
                raise ValueError(str(resp.get("error", "Invalid SemVer")))
            return bool(resp["result"]["matched"])
        return py_semver_matches(version, range_expr)

    def close(self) -> None:
        """Terminate the persistent worker subprocess cleanly."""
        with self._lock:
            if self._proc is not None:
                try:
                    for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                        if stream is not None and not stream.closed:
                            stream.close()
                    self._proc.terminate()
                    self._proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    self._proc.kill()
                    self._proc.wait(timeout=2)
                finally:
                    self._proc = None
