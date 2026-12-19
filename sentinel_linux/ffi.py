"""ctypes FFI bridge to zero-dependency C++20 `libsentinel_core.so` + Merkle FIM Drift Engine."""

from __future__ import annotations

import ctypes
import json
import os
import tempfile
from pathlib import Path
from typing import Any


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

    def sha256_self_test(self) -> dict[str, Any]:
        return self._take_json(self._lib.sentinel_sha256_self_test())

    def audit_elf_dir(self, path: str = "/usr/bin", max_files: int = 120) -> dict[str, Any]:
        return self._take_json(self._lib.sentinel_audit_elf_dir(path.encode("utf-8"), max_files))

    def inspect_processes(self, max_procs: int = 512) -> dict[str, Any]:
        return self._take_json(self._lib.sentinel_inspect_processes(max_procs))

    def inspect_sockets(self) -> dict[str, Any]:
        return self._take_json(self._lib.sentinel_inspect_sockets())

    def snapshot_fim(self, directory: str = "/etc/ssh", max_files: int = 200) -> dict[str, Any]:
        return self._take_json(self._lib.sentinel_snapshot_fim(directory.encode("utf-8"), max_files))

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
    b_map = {f["path"]: f for f in baseline.get("files", [])}
    c_map = {f["path"]: f for f in current.get("files", [])}

    changes: list[dict[str, Any]] = []
    for path in sorted(set(b_map.keys()) | set(c_map.keys())):
        bf = b_map.get(path)
        cf = c_map.get(path)
        if bf is None and cf is not None:
            changes.append({
                "path": path, "status": "ADDED",
                "before": "—", "after": f"mode {cf['mode']} | {cf['sha256'][:16]}...",
            })
        elif bf is not None and cf is None:
            changes.append({
                "path": path, "status": "DELETED",
                "before": f"mode {bf['mode']} | {bf['sha256'][:16]}...", "after": "(removed)",
            })
        elif bf is not None and cf is not None:
            if bf["sha256"] != cf["sha256"]:
                changes.append({
                    "path": path, "status": "CONTENT_MODIFIED",
                    "before": bf["sha256"][:20] + "...", "after": cf["sha256"][:20] + "...",
                })
            elif bf["mode"] != cf["mode"]:
                changes.append({
                    "path": path, "status": "PERM_DRIFT",
                    "before": f"mode {bf['mode']}", "after": f"mode {cf['mode']}",
                })

    root_matched = baseline.get("merkle_root") == current.get("merkle_root")
    return {
        "integrity_intact": root_matched and len(changes) == 0,
        "baseline_root": baseline.get("merkle_root", ""),
        "current_root": current.get("merkle_root", ""),
        "change_count": len(changes),
        "changes": changes,
    }
