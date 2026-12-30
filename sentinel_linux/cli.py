"""Unified CLI & Native Linux PyQt6 GUI Entry Point for Sentinel-Linux."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sentinel_linux import __version__
from sentinel_linux.cis_auditor import (
    audit_cis_kernel_baseline,
    audit_mount_hardening,
    audit_persistence_and_suid_surface,
    compute_overall_defense_score,
)
from sentinel_linux.ffi import SentinelNativeCore
from sentinel_linux.remediation import (
    atomic_write_text,
    export_executive_markdown,
    export_sarif_2_1_0,
    generate_sysctl_dropin,
    generate_systemd_sandbox_dropin,
)


def launch_gui() -> int:
    from PyQt6.QtWidgets import QApplication
    from sentinel_linux.gui.main_window import SentinelMainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("Sentinel-Linux")
    app.setApplicationVersion(__version__)
    win = SentinelMainWindow()
    win.show()
    return app.exec()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-linux",
        description="Sentinel-Linux: Real-Time Linux Defensive Kernel, ELF64 & Forensics Workstation",
    )
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("gui", help="Launch 6-workspace native Linux PyQt6 defensive GUI (default)")
    sub.add_parser("audit", help="Run full read-only CIS kernel, mount, persistence, socket & ELF64 audit")
    elf_p = sub.add_parser("elf", help="Audit ELF64 hardening on a file or directory via native C++20 core")
    elf_p.add_argument("target", nargs="?", default="/usr/bin")
    elf_p.add_argument("--max", type=int, default=120)
    sub.add_parser("procs", help="Inspect live userland /proc forensics (seccomp, capabilities, RWX)")
    sub.add_parser("sockets", help="Inspect live /proc/net listening sockets with PID attribution")
    sub.add_parser("fim-demo", help="Run safe isolated Merkle-rooted FIM tamper detection demo")
    bp = sub.add_parser("blueprint", help="Generate sysctl drop-in, systemd sandbox, SARIF 2.1.0, or Markdown")
    bp.add_argument("--format", choices=["sysctl", "systemd", "sarif", "markdown"], default="sysctl")
    bp.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    cmd = args.command or "gui"
    if cmd == "gui":
        return launch_gui()

    if cmd == "blueprint" and args.format in ("systemd", "sysctl"):
        if args.format == "systemd":
            text = generate_systemd_sandbox_dropin()
        else:
            text = generate_sysctl_dropin(audit_cis_kernel_baseline())
        if args.out:
            atomic_write_text(args.out, text)
            print(f"Wrote {len(text)} bytes to {args.out}")
        else:
            print(text)
        return 0

    core = SentinelNativeCore()
    if cmd == "elf":
        if args.max < 0:
            parser.error("--max must be a non-negative integer")
        print(json.dumps(core.audit_elf_dir(args.target, max_files=args.max), indent=2))
        return 0
    if cmd == "procs":
        print(json.dumps(core.inspect_processes(512), indent=2))
        return 0
    if cmd == "sockets":
        print(json.dumps(core.inspect_sockets(), indent=2))
        return 0
    if cmd == "fim-demo":
        res = core.run_isolated_fim_tamper_demo()
        print(json.dumps(res["diff"], indent=2))
        return 0 if not res["diff"]["integrity_intact"] and res["diff"]["change_count"] == 4 else 1

    cis = audit_cis_kernel_baseline()
    mounts = audit_mount_hardening()
    elf = core.audit_elf_dir("/usr/bin", max_files=120)
    sockets = core.inspect_sockets()

    if cmd == "blueprint" and args.format == "sarif":
        text = export_sarif_2_1_0(cis, elf, mounts, sockets)
        if args.out:
            atomic_write_text(args.out, text)
            print(f"Wrote {len(text)} bytes to {args.out}")
        else:
            print(text)
        return 0

    procs = core.inspect_processes(512)
    fim = core.snapshot_fim("/etc/ssh", max_files=100)
    overall = compute_overall_defense_score(cis, elf, mounts, sockets)

    if cmd == "audit":
        persist = audit_persistence_and_suid_surface()
        print(json.dumps({
            "overall_defense_score": overall,
            "cis": cis,
            "mounts": mounts,
            "persistence": persist,
            "elf_summary": {"scanned": elf["scanned"], "avg_score": elf["avg_score"], "controls": elf["controls"]},
            "procs_summary": procs["summary"],
            "sockets_summary": {"total": sockets["total"], "wildcard_exposed": sockets["wildcard_exposed"]},
            "fim_root": fim["merkle_root"],
        }, indent=2))
        return 0

    if cmd == "blueprint":
        text = export_executive_markdown(overall, cis, elf, procs, mounts, sockets, fim)
        if args.out:
            atomic_write_text(args.out, text)
            print(f"Wrote {len(text)} bytes to {args.out}")
        else:
            print(text)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
