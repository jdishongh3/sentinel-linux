"""ctypes FFI bridge to zero-dependency C++20 `libsentinel_core.so` + Merkle FIM Drift Engine."""

from __future__ import annotations

import ctypes
import hmac
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

_MAX_SIZE_T = ctypes.c_size_t(-1).value
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def locate_core_library() -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    candidates = [
        repo_root / "native" / "sentinel-core" / "libsentinel_core.so",
        Path.home() / ".local" / "lib" / "libsentinel_core.so",
        Path("/usr/local/lib/libsentinel_core.so"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(
        "libsentinel_core.so not found. Build it via: "
        "make -C native/sentinel-core all"
    )


class SentinelNativeCore:
    """Wrapper around hardened zero-dependency C++20 `libsentinel_core.so`."""

    def __init__(self, lib_path: Path | None = None) -> None:
        self.lib_path = lib_path or locate_core_library()
        self._lib = ctypes.CDLL(str(self.lib_path))
        self._bind()

    def _bind(self) -> None:
        L = self._lib
        L.sentinel_free_str.argtypes = [ctypes.c_void_p]
        L.sentinel_free_str.restype = None

        L.sentinel_audit_elf_dir.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        L.sentinel_audit_elf_dir.restype = ctypes.c_void_p

        L.sentinel_inspect_processes.argtypes = [ctypes.c_size_t]
        L.sentinel_inspect_processes.restype = ctypes.c_void_p

        L.sentinel_inspect_sockets.argtypes = []
        L.sentinel_inspect_sockets.restype = ctypes.c_void_p

        L.sentinel_snapshot_fim.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        L.sentinel_snapshot_fim.restype = ctypes.c_void_p

        L.sentinel_sha256_self_test.argtypes = []
        L.sentinel_sha256_self_test.restype = ctypes.c_void_p

    def _take_json(self, ptr: int | None) -> dict[str, Any]:
        if not ptr:
            raise RuntimeError("Native sentinel-core returned null pointer")
        try:
            raw = ctypes.string_at(ptr).decode("utf-8")
            return json.loads(raw)
        finally:
            self._lib.sentinel_free_str(ptr)

    @staticmethod
    def _encode_path(path: str) -> bytes:
        if "\x00" in path:
            raise ValueError("Path must not contain embedded NUL bytes")
        return os.fsencode(path)

    @staticmethod
    def _validate_limit(name: str, value: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > _MAX_SIZE_T:
            raise ValueError(f"{name} must be an integer in [0, {_MAX_SIZE_T}], got {value!r}")
        return value

    def sha256_self_test(self) -> dict[str, Any]:
        return self._take_json(self._lib.sentinel_sha256_self_test())

    def audit_elf_dir(self, path: str = "/usr/bin", max_files: int = 120) -> dict[str, Any]:
        limit = self._validate_limit("max_files", max_files)
        return self._take_json(self._lib.sentinel_audit_elf_dir(self._encode_path(path), limit))

    def inspect_processes(self, max_procs: int = 512) -> dict[str, Any]:
        limit = self._validate_limit("max_procs", max_procs)
        return self._take_json(self._lib.sentinel_inspect_processes(limit))

    def inspect_sockets(self) -> dict[str, Any]:
        return self._take_json(self._lib.sentinel_inspect_sockets())

    def snapshot_fim(self, directory: str = "/etc/ssh", max_files: int = 200) -> dict[str, Any]:
        limit = self._validate_limit("max_files", max_files)
        return self._take_json(self._lib.sentinel_snapshot_fim(self._encode_path(directory), limit))

    def run_isolated_fim_tamper_demo(self) -> dict[str, Any]:
        """Safe isolated sandbox test: creates temp config files, baselines Merkle root, mutates, diffs, and cleans up."""
        with tempfile.TemporaryDirectory(prefix="sentinel_fim_demo_") as td:
            root = Path(td)
            (root / "sshd_config").write_text("PermitRootLogin no\nPasswordAuthentication no\n", encoding="utf-8")
            (root / "sysctl.conf").write_text("kernel.kptr_restrict = 2\n", encoding="utf-8")
            (root / "audit.rules").write_text("-w /etc/shadow -p wa -k identity\n", encoding="utf-8")
            os.chmod(root / "sshd_config", 0o600)
            os.chmod(root / "sysctl.conf", 0o644)
            os.chmod(root / "audit.rules", 0o600)

            base = self.snapshot_fim(td, max_files=64)

            # Simulate unauthorized drift inside isolated sandbox only
            (root / "sshd_config").write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
            os.chmod(root / "audit.rules", 0o666)
            (root / "unexpected_dropin.conf").write_text("# unauthorized drop-in\n", encoding="utf-8")
            (root / "sysctl.conf").unlink()

            after = self.snapshot_fim(td, max_files=64)
            diff = diff_fim_snapshots(base, after)
            return {"baseline": base, "current": after, "diff": diff}


def diff_fim_snapshots(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two cryptographic Merkle FIM snapshots and classify every drift event."""
    b_map = {f["path"]: f for f in baseline.get("files", []) if isinstance(f, dict) and "path" in f}
    c_map = {f["path"]: f for f in current.get("files", []) if isinstance(f, dict) and "path" in f}

    changes: list[dict[str, Any]] = []
    for path in sorted(set(b_map.keys()) | set(c_map.keys())):
        bf = b_map.get(path)
        cf = c_map.get(path)
        if bf is None and cf is not None:
            c_sha = str(cf.get("sha256", ""))
            changes.append({
                "path": path, "status": "ADDED",
                "before": "—", "after": f"mode {cf.get('mode', '????')} | {c_sha[:16]}...",
            })
        elif bf is not None and cf is None:
            b_sha = str(bf.get("sha256", ""))
            changes.append({
                "path": path, "status": "DELETED",
                "before": f"mode {bf.get('mode', '????')} | {b_sha[:16]}...", "after": "(removed)",
            })
        elif bf is not None and cf is not None:
            b_type = bf.get("type", "file")
            c_type = cf.get("type", "file")
            b_mode = str(bf.get("mode", "????"))
            c_mode = str(cf.get("mode", "????"))
            b_sha = str(bf.get("sha256", ""))
            c_sha = str(cf.get("sha256", ""))
            if b_type != c_type:
                changes.append({
                    "path": path, "status": "TYPE_CHANGED",
                    "before": f"{b_type} | mode {b_mode}",
                    "after": f"{c_type} | mode {c_mode}",
                })
            else:
                if not hmac.compare_digest(b_sha, c_sha) or bf.get("size") != cf.get("size"):
                    changes.append({
                        "path": path, "status": "CONTENT_MODIFIED",
                        "before": b_sha[:20] + "...", "after": c_sha[:20] + "...",
                    })
                if b_mode != c_mode:
                    changes.append({
                        "path": path, "status": "PERM_DRIFT",
                        "before": f"mode {b_mode}", "after": f"mode {c_mode}",
                    })

    b_root = baseline.get("merkle_root")
    c_root = current.get("merkle_root")
    roots_valid = (
        isinstance(b_root, str)
        and isinstance(c_root, str)
        and bool(_SHA256_HEX_RE.fullmatch(b_root))
        and bool(_SHA256_HEX_RE.fullmatch(c_root))
    )
    root_matched = roots_valid and hmac.compare_digest(b_root, c_root)
    return {
        "integrity_intact": root_matched and len(changes) == 0,
        "baseline_root": b_root if isinstance(b_root, str) else "",
        "current_root": c_root if isinstance(c_root, str) else "",
        "change_count": len(changes),
        "changes": changes,
    }
