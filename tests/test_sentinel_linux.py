"""End-to-End Automated Test Suite for Sentinel-Linux (C++20 FFI + CIS/FIM + PyQt6 Offscreen GUI)."""

from __future__ import annotations

import json
import os
import unittest

from sentinel_linux.cis_auditor import (
    audit_cis_kernel_baseline,
    audit_mount_hardening,
    audit_persistence_and_suid_surface,
    compute_overall_defense_score,
)
from sentinel_linux.ffi import SentinelNativeCore
from sentinel_linux.remediation import (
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
