"""End-to-End Automated Test Suite for Sentinel-Linux (C++20 FFI + CIS/FIM + PyQt6 Offscreen GUI)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinel_linux.cis_auditor import (
    audit_cis_kernel_baseline,
    audit_mount_hardening,
    audit_persistence_and_suid_surface,
    compute_overall_defense_score,
)
from sentinel_linux.cli import main as cli_main
from sentinel_linux.ffi import SentinelNativeCore, diff_fim_snapshots
from sentinel_linux.remediation import (
    atomic_write_text,
    export_executive_markdown,
    export_sarif_2_1_0,
    generate_sysctl_dropin,
    generate_systemd_sandbox_dropin,
)


class TestSentinelLinux(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.core = SentinelNativeCore()

    def test_01_sha256_and_self_elf64_hardening_a_plus(self) -> None:
        sha = self.core.sha256_self_test()
        self.assertTrue(sha["passed"])

        # Audit libsentinel_core.so itself: must achieve A+ (>= 95/100; 100/100 on x86_64 with CET)
        self_elf = self.core.audit_elf_dir(str(self.core.lib_path), max_files=1)
        self.assertEqual(self_elf["scanned"], 1)
        b = self_elf["binaries"][0]
        self.assertTrue(b["pie"])
        self.assertTrue(b["nx"])
        self.assertEqual(b["relro"], "Full")
        self.assertTrue(b["canary"])
        self.assertTrue(b["fortify"])
        self.assertTrue(b["zero_rwx"])
        self.assertEqual(b["grade"], "A+")

    def test_02_usr_bin_elf_fleet_and_proc_forensics(self) -> None:
        elf = self.core.audit_elf_dir("/usr/bin", max_files=40)
        self.assertGreater(elf["scanned"], 10)
        self.assertGreater(elf["avg_score"], 50.0)

        procs = self.core.inspect_processes(max_procs=256)
        self.assertGreater(procs["total"], 1)

        socks = self.core.inspect_sockets()
        self.assertIn("sockets", socks)

    def test_03_isolated_merkle_fim_tamper_detection(self) -> None:
        demo = self.core.run_isolated_fim_tamper_demo()
        diff = demo["diff"]
        self.assertFalse(diff["integrity_intact"])
        self.assertNotEqual(diff["baseline_root"], diff["current_root"])
        statuses = {c["status"] for c in diff["changes"]}
        self.assertEqual(statuses, {"CONTENT_MODIFIED", "PERM_DRIFT", "ADDED", "DELETED"})

    def test_04_cis_baseline_mounts_persistence_and_exporters(self) -> None:
        cis = audit_cis_kernel_baseline()
        self.assertEqual(cis["total"], 20)
        mounts = audit_mount_hardening()
        self.assertEqual(mounts["total"], 5)
        persist = audit_persistence_and_suid_surface()
        self.assertGreaterEqual(len(persist["findings"]), 4)

        elf = self.core.audit_elf_dir("/usr/bin", max_files=24)
        procs = self.core.inspect_processes(128)
        socks = self.core.inspect_sockets()
        fim = self.core.snapshot_fim("/etc/ssh", max_files=50)
        overall = compute_overall_defense_score(cis, elf, mounts, socks)
        self.assertGreaterEqual(overall, 0)
        self.assertLessEqual(overall, 100)

        sysctl = generate_sysctl_dropin(cis)
        self.assertIn("99-sentinel-hardening.conf", sysctl)
        sysd = generate_systemd_sandbox_dropin()
        self.assertIn("MemoryDenyWriteExecute=yes", sysd)
        sarif = json.loads(export_sarif_2_1_0(cis, elf, mounts, socks))
        self.assertEqual(sarif["version"], "2.1.0")
        md = export_executive_markdown(overall, cis, elf, procs, mounts, socks, fim)
        self.assertIn("Sentinel-Linux", md)

    def test_05_pyqt6_offscreen_6_workspace_gui(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from sentinel_linux.gui.main_window import SentinelMainWindow

        app = QApplication.instance() or QApplication([])
        win = SentinelMainWindow(core=self.core)
        win.show()
        app.processEvents()

        for idx in range(6):
            win.switch_workspace(idx)
            app.processEvents()
            self.assertEqual(win.stack.currentIndex(), idx)

        # Verify isolated FIM tamper sandbox inside GUI
        win.switch_workspace(4)
        win.action_run_fim_sandbox_demo()
        self.assertIn("INTEGRITY DRIFT DETECTED (4 EVENTS)", win.lbl_fim_verdict.text())

        # Verify self ELF64 audit inside GUI
        win.switch_workspace(2)
        win.action_audit_self_so()
        self.assertEqual(win.last_elf["binaries"][0]["grade"], "A+")

        pm = win.grab()
        self.assertGreaterEqual(pm.width(), 1200)
        self.assertGreaterEqual(pm.height(), 750)
        win.close()

    def test_06_ffi_bounds_and_simultaneous_fim_drift_and_symlinks(self) -> None:
        # Negative limits and embedded NUL bytes must raise ValueError instead of wrapping size_t
        with self.assertRaises(ValueError):
            self.core.audit_elf_dir("/usr/bin", max_files=-1)
        with self.assertRaises(ValueError):
            self.core.inspect_processes(max_procs=-5)
        with self.assertRaises(ValueError):
            self.core.snapshot_fim("/tmp", max_files=-1)
        with self.assertRaises(ValueError):
            self.core.audit_elf_dir("/usr/bin\x00evil", max_files=1)

        with tempfile.TemporaryDirectory(prefix="sentinel_fim_reg_") as td:
            root = Path(td)
            cfg = root / "config.conf"
            cfg.write_text("v1\n", encoding="utf-8")
            os.chmod(cfg, 0o600)
            # Non-UTF-8 raw filename must not crash UTF-8 JSON decoding across FFI
            raw_path = os.path.join(os.fsencode(td), b"raw_\xff_entry")
            with open(raw_path, "wb") as fh:
                fh.write(b"payload")

            base = self.core.snapshot_fim(td, max_files=64)
            self.assertEqual(base["file_count"], 2)

            # Mutate BOTH content and permissions simultaneously; neither drift event may be masked
            cfg.write_text("v2-tampered\n", encoding="utf-8")
            os.chmod(cfg, 0o666)
            # Add symlink pointing to /dev/zero (must be hashed as symlink target, never followed)
            os.symlink("/dev/zero", root / "dropin.link")

            cur = self.core.snapshot_fim(td, max_files=64)
            diff = diff_fim_snapshots(base, cur)
            self.assertFalse(diff["integrity_intact"])
            cfg_events = {c["status"] for c in diff["changes"] if c["path"] == "config.conf"}
            self.assertEqual(cfg_events, {"CONTENT_MODIFIED", "PERM_DRIFT"})
            link_events = [c for c in diff["changes"] if c["path"] == "dropin.link"]
            self.assertEqual(len(link_events), 1)
            self.assertEqual(link_events[0]["status"], "ADDED")

            # Replace regular file with symlink -> must report TYPE_CHANGED
            cfg.unlink()
            os.symlink("/etc/hosts", cfg)
            cur2 = self.core.snapshot_fim(td, max_files=64)
            diff2 = diff_fim_snapshots(cur, cur2)
            self.assertFalse(diff2["integrity_intact"])
            self.assertTrue(
                any(c["path"] == "config.conf" and c["status"] == "TYPE_CHANGED" for c in diff2["changes"])
            )

    def test_07_remediation_hardening_sarif_rules_and_cis_edge_cases(self) -> None:
        # Reject directive/newline/path-traversal injection in systemd unit names
        for bad_unit in ("evil.service\nExecStart=/bin/sh", "../evil.service", "a/b.service", ""):
            with self.assertRaises(ValueError):
                generate_systemd_sandbox_dropin(bad_unit)
        ok_unit = generate_systemd_sandbox_dropin("sentinel-worker@1.service")
        self.assertIn("sentinel-worker@1.service", ok_unit)

        # SARIF 2.1.0 must register tool.driver.rules for every emitted ruleId
        synthetic_cis = {
            "hostname": "host\nInjected=1",
            "kernel": "6.12",
            "arch": "x86_64",
            "passed": 0,
            "total": 1,
            "score": 0,
            "checks": [{
                "cis_id": "CIS-1.5.1",
                "category": "Memory",
                "key": "kernel.randomize_va_space",
                "value": "0|bad\nline",
                "target": "2 (Full ASLR)",
                "passed": False,
                "remediation_line": "kernel.randomize_va_space = 2",
            }],
        }
        synthetic_elf = {
            "directory": "/usr/bin",
            "scanned": 1,
            "elapsed_ms": 0.5,
            "avg_score": 40.0,
            "binaries": [{
                "path": "/usr/bin/my test bin",
                "score": 40,
                "grade": "F",
                "pie": False,
                "nx": True,
                "relro": "None",
                "canary": False,
                "fortify": False,
                "zero_rwx": True,
            }],
        }
        synthetic_mounts = {
            "mounts": [{"mountpoint": "/tmp", "missing": ["noexec"], "hardened": False}],
        }
        synthetic_sockets = {
            "total": 1,
            "wildcard_exposed": 1,
            "sockets": [{
                "proto": "tcp",
                "local_addr": "0.0.0.0",
                "port": 8080,
                "pid": 123,
                "process": "demo",
                "wildcard": True,
            }],
        }
        sarif = json.loads(export_sarif_2_1_0(synthetic_cis, synthetic_elf, synthetic_mounts, synthetic_sockets))
        run = sarif["runs"][0]
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        emitted_ids = {r["ruleId"] for r in run["results"]}
        self.assertEqual(rule_ids, emitted_ids)
        elf_uris = [
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in run["results"]
            if r["ruleId"] == "ELF-HARDENING-LOW"
        ]
        self.assertEqual(elf_uris, ["/usr/bin/my%20test%20bin"])

        # Sysctl & Markdown sanitize newlines and pipes
        sysctl_txt = generate_sysctl_dropin(synthetic_cis)
        self.assertNotIn("\nInjected=1", sysctl_txt)
        md_txt = export_executive_markdown(
            50, synthetic_cis, synthetic_elf, {"total": 1, "summary": {}},
            synthetic_mounts, synthetic_sockets, {"directory": "/etc/ssh", "file_count": 0, "merkle_root": "0" * 64},
        )
        self.assertIn("0\\|bad line", md_txt)

        # Unreadable /proc/mounts must fail closed with explicit error detail (no silent pass)
        with mock.patch("sentinel_linux.cis_auditor.Path.read_text", side_effect=PermissionError("denied")):
            m_err = audit_mount_hardening()
            self.assertEqual(m_err["hardened"], 0)
            self.assertEqual(m_err["score"], 0)
            self.assertTrue(all("read error" in row["options"] for row in m_err["mounts"]))

        # CIS LSM check must use exact comma-separated tokens (not substring match)
        with mock.patch("sentinel_linux.cis_auditor.Path.read_text", return_value="capability,notapparmor,selinux_disabled"):
            cis_lsm = audit_cis_kernel_baseline()
            lsm_row = next(c for c in cis_lsm["checks"] if c["cis_id"] == "CIS-1.6.1")
            self.assertFalse(lsm_row["passed"])

    def test_08_second_order_fail_closed_invariants_atomic_io_and_cli(self) -> None:
        # Empty / missing / malformed Merkle roots must FAIL CLOSED (never integrity_intact=True)
        self.assertFalse(diff_fim_snapshots({}, {})["integrity_intact"])
        self.assertFalse(diff_fim_snapshots({"merkle_root": ""}, {"merkle_root": ""})["integrity_intact"])
        self.assertFalse(diff_fim_snapshots({"merkle_root": "bad"}, {"merkle_root": "bad"})["integrity_intact"])

        # Size mismatch with identical reported sha256 must still flag CONTENT_MODIFIED
        valid_root = "a" * 64
        d_sz = diff_fim_snapshots(
            {"merkle_root": valid_root, "files": [{"path": "x", "mode": "0600", "size": 10, "sha256": "b" * 64}]},
            {"merkle_root": valid_root, "files": [{"path": "x", "mode": "0600", "size": 20, "sha256": "b" * 64}]},
        )
        self.assertFalse(d_sz["integrity_intact"])
        self.assertEqual(d_sz["changes"][0]["status"], "CONTENT_MODIFIED")

        # Bool-as-int and >UINT64_MAX limits must be rejected by FFI boundary
        for bad_lim in (True, False, 1 << 80):
            with self.assertRaises(ValueError):
                self.core.audit_elf_dir("/usr/bin", max_files=bad_lim)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                self.core.inspect_processes(max_procs=bad_lim)  # type: ignore[arg-type]

        # compute_overall_defense_score must handle NaN, Inf, bool, negative wildcards without crashing
        s_nan = compute_overall_defense_score(
            {"score": float("nan")},
            {"avg_score": float("inf")},
            {"score": True},
            {"wildcard_exposed": -99},
        )
        self.assertGreaterEqual(s_nan, 0)
        self.assertLessEqual(s_nan, 100)
        self.assertEqual(s_nan, 15)  # only sock_score=100 contributes 0.15*100=15

        # Atomic blueprint export leaves zero stray temp files and overwrites cleanly
        with tempfile.TemporaryDirectory(prefix="sentinel_atomic_") as td:
            out_file = Path(td) / "sub" / "99-sentinel-hardening.conf"
            atomic_write_text(out_file, "first\n")
            atomic_write_text(out_file, "second\n")
            self.assertEqual(out_file.read_text(encoding="utf-8"), "second\n")
            self.assertEqual(list(out_file.parent.iterdir()), [out_file])

            # CLI fast paths for systemd & sysctl blueprints + negative --max rejection
            sysd_out = Path(td) / "10-sentinel-sandbox.conf"
            self.assertEqual(cli_main(["blueprint", "--format", "systemd", "--out", str(sysd_out)]), 0)
            self.assertIn("ProtectSystem=strict", sysd_out.read_text(encoding="utf-8"))
            with self.assertRaises(SystemExit) as cm:
                cli_main(["elf", "/usr/bin", "--max", "-1"])
            self.assertNotEqual(cm.exception.code, 0)

        # Unreadable /usr/bin in persistence triage must emit WARN instead of silent 0
        with mock.patch("sentinel_linux.cis_auditor.os.scandir", side_effect=PermissionError("denied")):
            p_err = audit_persistence_and_suid_surface()
            suid_row = next(f for f in p_err["findings"] if "SUID" in f["surface"])
            self.assertEqual(suid_row["status"], "WARN")


if __name__ == "__main__":
    unittest.main(verbosity=2)
