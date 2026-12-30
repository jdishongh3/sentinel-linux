"""Read-Only CIS Linux Kernel Baseline (20 Controls), Mount Hardening & Persistence Triage."""

from __future__ import annotations

import math
import os
import platform
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_MOUNT_OCTAL_RE = re.compile(r"\\([0-7]{3})")


def _unescape_mount_field(field: str) -> str:
    return _MOUNT_OCTAL_RE.sub(lambda m: chr(int(m.group(1), 8)), field)


def _clamp_score(val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0.0
    fval = float(val)
    if not math.isfinite(fval):
        return 0.0
    return max(0.0, min(100.0, fval))


@dataclass(frozen=True)
class SysctlSpec:
    cis_id: str
    category: str
    key: str
    path: str
    target_val: str
    target_desc: str
    check_mode: str  # "eq", "ge", "contains_any"
    remediation_line: str


CIS_KERNEL_SPECS: tuple[SysctlSpec, ...] = (
    SysctlSpec("CIS-1.5.1", "Memory", "kernel.randomize_va_space", "/proc/sys/kernel/randomize_va_space", "2", "2 (Full ASLR)", "eq", "kernel.randomize_va_space = 2"),
    SysctlSpec("CIS-1.5.2", "Process", "kernel.yama.ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope", "1", ">= 1 (Restricted ptrace)", "ge", "kernel.yama.ptrace_scope = 2"),
    SysctlSpec("CIS-1.5.3", "Kernel", "kernel.kptr_restrict", "/proc/sys/kernel/kptr_restrict", "1", ">= 1 (Hide kernel pointers)", "ge", "kernel.kptr_restrict = 2"),
    SysctlSpec("CIS-1.5.4", "Kernel", "kernel.dmesg_restrict", "/proc/sys/kernel/dmesg_restrict", "1", "1 (Restrict dmesg)", "eq", "kernel.dmesg_restrict = 1"),
    SysctlSpec("CIS-1.5.5", "eBPF", "kernel.unprivileged_bpf_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", "1", ">= 1 (Block unpriv eBPF)", "ge", "kernel.unprivileged_bpf_disabled = 1"),
    SysctlSpec("CIS-1.5.6", "JIT", "net.core.bpf_jit_harden", "/proc/sys/net/core/bpf_jit_harden", "2", "2 (Harden BPF JIT)", "eq", "net.core.bpf_jit_harden = 2"),
    SysctlSpec("CIS-1.5.7", "Kernel", "kernel.perf_event_paranoid", "/proc/sys/kernel/perf_event_paranoid", "2", ">= 2 (Restrict perf)", "ge", "kernel.perf_event_paranoid = 3"),
    SysctlSpec("CIS-1.5.8", "Kernel", "kernel.kexec_load_disabled", "/proc/sys/kernel/kexec_load_disabled", "1", "1 (Disable kexec)", "eq", "kernel.kexec_load_disabled = 1"),
    SysctlSpec("CIS-1.5.9", "Filesystem", "fs.suid_dumpable", "/proc/sys/fs/suid_dumpable", "0", "0 (No SUID core dumps)", "eq", "fs.suid_dumpable = 0"),
    SysctlSpec("CIS-1.5.10", "Filesystem", "fs.protected_hardlinks", "/proc/sys/fs/protected_hardlinks", "1", "1 (Hardlink protection)", "eq", "fs.protected_hardlinks = 1"),
    SysctlSpec("CIS-1.5.11", "Filesystem", "fs.protected_symlinks", "/proc/sys/fs/protected_symlinks", "1", "1 (Symlink protection)", "eq", "fs.protected_symlinks = 1"),
    SysctlSpec("CIS-1.5.12", "Filesystem", "fs.protected_fifos", "/proc/sys/fs/protected_fifos", "1", ">= 1 (FIFO protection)", "ge", "fs.protected_fifos = 2"),
    SysctlSpec("CIS-1.5.13", "Filesystem", "fs.protected_regular", "/proc/sys/fs/protected_regular", "1", ">= 1 (Regular file protection)", "ge", "fs.protected_regular = 2"),
    SysctlSpec("CIS-3.2.1", "Network", "net.ipv4.conf.all.accept_redirects", "/proc/sys/net/ipv4/conf/all/accept_redirects", "0", "0 (Reject ICMP redirects)", "eq", "net.ipv4.conf.all.accept_redirects = 0"),
    SysctlSpec("CIS-3.2.2", "Network", "net.ipv4.conf.all.send_redirects", "/proc/sys/net/ipv4/conf/all/send_redirects", "0", "0 (No ICMP send redirects)", "eq", "net.ipv4.conf.all.send_redirects = 0"),
    SysctlSpec("CIS-3.2.3", "Network", "net.ipv4.conf.all.accept_source_route", "/proc/sys/net/ipv4/conf/all/accept_source_route", "0", "0 (No source routing)", "eq", "net.ipv4.conf.all.accept_source_route = 0"),
    SysctlSpec("CIS-3.2.4", "Network", "net.ipv4.conf.all.rp_filter", "/proc/sys/net/ipv4/conf/all/rp_filter", "1", ">= 1 (Reverse path filter)", "ge", "net.ipv4.conf.all.rp_filter = 1"),
    SysctlSpec("CIS-3.2.5", "Network", "net.ipv4.tcp_syncookies", "/proc/sys/net/ipv4/tcp_syncookies", "1", "1 (SYN flood protection)", "eq", "net.ipv4.tcp_syncookies = 1"),
    SysctlSpec("CIS-3.2.6", "Network", "net.ipv4.icmp_echo_ignore_broadcasts", "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", "1", "1 (Ignore broadcast ping)", "eq", "net.ipv4.icmp_echo_ignore_broadcasts = 1"),
    SysctlSpec("CIS-1.6.1", "MAC / LSM", "security.lsm", "/sys/kernel/security/lsm", "landlock,apparmor,selinux", "landlock / apparmor / selinux", "contains_any", "# Enable lsm=landlock,lockdown,yama,apparmor in GRUB"),
)


def audit_cis_kernel_baseline() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    for sp in CIS_KERNEL_SPECS:
        val: str | None = None
        try:
            val = Path(sp.path).read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            val = None

        passed = False
        if val is not None:
            if sp.check_mode == "eq":
                passed = (val == sp.target_val)
            elif sp.check_mode == "ge":
                try:
                    passed = int(val) >= int(sp.target_val)
                except ValueError:
                    passed = False
            elif sp.check_mode == "contains_any":
                tokens = {t.strip() for t in sp.target_val.split(",") if t.strip()}
                observed_tokens = {t.strip() for t in val.split(",") if t.strip()}
                passed = bool(tokens & observed_tokens)

        checks.append({
            "cis_id": sp.cis_id,
            "category": sp.category,
            "key": sp.key,
            "value": val if val is not None else "N/A",
            "target": sp.target_desc,
            "passed": passed,
            "remediation_line": sp.remediation_line,
        })

    passed_cnt = sum(1 for c in checks if c["passed"])
    score = int(round((passed_cnt / max(len(checks), 1)) * 100))
    return {
        "hostname": platform.node(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "passed": passed_cnt,
        "total": len(checks),
        "score": score,
        "checks": checks,
    }


def audit_mount_hardening() -> dict[str, Any]:
    """Audit /proc/mounts for CIS mount options (noexec, nosuid, nodev) on sensitive partitions."""
    watched = {
        "/tmp": ("noexec", "nosuid", "nodev"),
        "/dev/shm": ("noexec", "nosuid", "nodev"),
        "/var/tmp": ("noexec", "nosuid", "nodev"),
        "/run": ("nosuid", "nodev"),
        "/proc": ("nosuid", "nodev", "noexec"),
    }
    found: dict[str, dict[str, Any]] = {}
    mounts_readable = True
    try:
        for line in Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            dev = _unescape_mount_field(parts[0])
            mnt = _unescape_mount_field(parts[1])
            fstype = _unescape_mount_field(parts[2])
            opts_str = _unescape_mount_field(parts[3])
            if mnt in watched:
                opts = set(opts_str.split(","))
                req = watched[mnt]
                missing = [o for o in req if o not in opts]
                found[mnt] = {
                    "mountpoint": mnt,
                    "device": dev,
                    "fstype": fstype,
                    "options": opts_str,
                    "missing": missing,
                    "hardened": len(missing) == 0,
                }
    except OSError as exc:
        mounts_readable = False
        read_error = exc.strerror or str(exc)

    rows = []
    for mp, req in watched.items():
        if mp in found:
            rows.append(found[mp])
        elif not mounts_readable:
            rows.append({
                "mountpoint": mp,
                "device": "(unreadable)",
                "fstype": "unknown",
                "options": f"/proc/mounts read error: {read_error}",
                "missing": list(req),
                "hardened": False,
            })
        else:
            rows.append({
                "mountpoint": mp,
                "device": "(shared with /)",
                "fstype": "root-fs",
                "options": "not separately mounted",
                "missing": list(req),
                "hardened": False,
            })

    hardened_cnt = sum(1 for r in rows if r["hardened"])
    score = int(round((hardened_cnt / max(len(rows), 1)) * 100))
    return {"hardened": hardened_cnt, "total": len(rows), "score": score, "mounts": rows}


def audit_persistence_and_suid_surface() -> dict[str, Any]:
    """Strictly read-only triage of Linux persistence locations & SUID binary footprint."""
    findings: list[dict[str, str]] = []

    # 1. /etc/ld.so.preload hijack check
    preload = Path("/etc/ld.so.preload")
    try:
        preload_exists = preload.exists() or preload.is_symlink()
    except OSError:
        preload_exists = False
    if preload_exists:
        try:
            content = preload.read_text(encoding="utf-8", errors="ignore").strip()
            findings.append({
                "surface": "/etc/ld.so.preload",
                "status": "ALERT" if content else "CLEAN",
                "detail": f"Active LD preload entries: {content[:80]}" if content else "Present but empty",
            })
        except OSError:
            findings.append({"surface": "/etc/ld.so.preload", "status": "WARN", "detail": "Present but unreadable by current UID"})
    else:
        findings.append({"surface": "/etc/ld.so.preload", "status": "CLEAN", "detail": "Not present (no global LD_PRELOAD hook)"})

    # 2. /etc/cron.d entries
    cron_d = Path("/etc/cron.d")
    if cron_d.is_dir():
        try:
            entries = sorted(p.name for p in cron_d.iterdir() if not p.name.startswith(".") and p.is_file())
            findings.append({
                "surface": "/etc/cron.d",
                "status": "INFO",
                "detail": f"{len(entries)} scheduled system jobs: {', '.join(entries[:6]) or 'none'}",
            })
        except OSError:
            findings.append({
                "surface": "/etc/cron.d",
                "status": "WARN",
                "detail": "Directory unreadable by current UID",
            })

    # 3. Custom /etc/systemd/system/*.service units
    sysd = Path("/etc/systemd/system")
    if sysd.is_dir():
        try:
            units = sorted(p.name for p in sysd.iterdir() if p.name.endswith(".service") and p.is_file())
            findings.append({
                "surface": "/etc/systemd/system",
                "status": "INFO",
                "detail": f"{len(units)} custom/local service units: {', '.join(units[:5]) or 'none'}",
            })
        except OSError:
            findings.append({
                "surface": "/etc/systemd/system",
                "status": "WARN",
                "detail": "Directory unreadable by current UID",
            })

    # 4. ~/.ssh/authorized_keys permission check
    auth_keys = Path.home() / ".ssh" / "authorized_keys"
    try:
        st = auth_keys.lstat()
        if stat.S_ISLNK(st.st_mode):
            findings.append({
                "surface": str(auth_keys),
                "status": "WARN",
                "detail": "authorized_keys is a symlink (verify target ownership & permissions)",
            })
        elif stat.S_ISREG(st.st_mode):
            mode = stat.S_IMODE(st.st_mode)
            ok = (mode & 0o077) == 0
            findings.append({
                "surface": str(auth_keys),
                "status": "CLEAN" if ok else "WARN",
                "detail": f"Permissions 0{mode:03o} ({'strict 0600' if ok else 'group/world accessible!'})",
            })
        else:
            findings.append({
                "surface": str(auth_keys),
                "status": "WARN",
                "detail": "Non-regular file present at authorized_keys path",
            })
    except FileNotFoundError:
        findings.append({"surface": "~/.ssh/authorized_keys", "status": "CLEAN", "detail": "No user authorized_keys file present"})
    except OSError:
        findings.append({"surface": "~/.ssh/authorized_keys", "status": "WARN", "detail": "Unable to stat ~/.ssh/authorized_keys"})

    # 5. Read-only SUID binary count in /usr/bin (fast os.scandir without Path churn)
    suid_bins: list[str] = []
    suid_readable = True
    usr_bin = Path("/usr/bin")
    if usr_bin.is_dir():
        try:
            with os.scandir(usr_bin) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if stat.S_ISREG(st.st_mode) and (st.st_mode & stat.S_ISUID):
                            suid_bins.append(entry.name)
                    except OSError:
                        continue
            suid_bins.sort()
        except OSError:
            suid_readable = False
    if not suid_readable:
        findings.append({
            "surface": "/usr/bin SUID Footprint",
            "status": "WARN",
            "detail": "/usr/bin directory unreadable by current UID",
        })
    else:
        findings.append({
            "surface": "/usr/bin SUID Footprint",
            "status": "WARN" if len(suid_bins) > 15 else "INFO",
            "detail": f"{len(suid_bins)} SUID binaries detected: {', '.join(suid_bins[:8])}" + ("..." if len(suid_bins) > 8 else ""),
        })

    return {
        "suid_count": len(suid_bins),
        "suid_binaries": suid_bins,
        "findings": findings,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def compute_overall_defense_score(
    cis: dict[str, Any],
    elf: dict[str, Any],
    mounts: dict[str, Any],
    sockets: dict[str, Any],
) -> int:
    raw_wc = sockets.get("wildcard_exposed", 0)
    if isinstance(raw_wc, bool) or not isinstance(raw_wc, (int, float)) or not math.isfinite(float(raw_wc)):
        wc = 0
    else:
        wc = max(0, int(raw_wc))
    sock_penalty = min(20, wc * 5)
    sock_score = max(0, 100 - sock_penalty)
    overall = (
        0.35 * _clamp_score(cis.get("score", 0))
        + 0.30 * _clamp_score(elf.get("avg_score", 0))
        + 0.20 * _clamp_score(mounts.get("score", 0))
        + 0.15 * sock_score
    )
    return max(0, min(100, int(round(overall))))
