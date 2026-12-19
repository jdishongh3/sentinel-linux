"""Automated Blue-Team Hardening Blueprint, systemd Sandbox, SARIF 2.1.0 & Markdown Exporters."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sentinel_linux import __version__


def generate_sysctl_dropin(cis: dict[str, Any]) -> str:
    failing = [c for c in cis.get("checks", []) if not c["passed"]]
    lines = [
        "# ============================================================================",
        f"# Sentinel-Linux v{__version__} — Automated CIS Linux Kernel Hardening Drop-In",
        f"# Target Host: {cis.get('hostname', 'linux')} (Linux {cis.get('kernel', '')})",
        f"# Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "# Review carefully, then deploy to: /etc/sysctl.d/99-sentinel-hardening.conf",
        "# Apply via: sudo sysctl --system",
        "# ============================================================================",
        "",
    ]
    if not failing:
        lines.append("# All 20 audited CIS kernel controls are already compliant!")
    else:
        for c in failing:
            lines.append(f"# [{c['cis_id']} | {c['category']}] Observed={c['value']} -> Target={c['target']}")
            lines.append(c["remediation_line"])
            lines.append("")
    return "\n".join(lines) + "\n"


def generate_systemd_sandbox_dropin(service_name: str = "enterprise-agent.service") -> str:
    return f"""# ============================================================================
# Sentinel-Linux v{__version__} — Hardened systemd Service Sandboxing Drop-In
# Deploy to: /etc/systemd/system/{service_name}.d/10-sentinel-sandbox.conf
# Verify exposure score via: systemd-analyze security {service_name}
# ============================================================================
[Service]
# Privilege & Capability Containment
DynamicUser=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=yes

# Filesystem & Mount Isolation
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ReadOnlyPaths=/

# Memory & Syscall Attack-Surface Reduction
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @module @raw-io @reboot @debug
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077
"""


def export_sarif_2_1_0(
    cis: dict[str, Any],
    elf: dict[str, Any],
    mounts: dict[str, Any],
    sockets: dict[str, Any],
) -> str:
    results = []
    for c in cis.get("checks", []):
        if not c["passed"]:
            results.append({
                "ruleId": c["cis_id"],
                "level": "warning",
                "message": {
                    "text": f"CIS Kernel Control {c['key']} = '{c['value']}' (target: {c['target']}). "
                            f"Apply: {c['remediation_line']}"
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"sysctl/{c['key']}"}}}],
            })

    for b in elf.get("binaries", []):
        if b["score"] < 80:
            results.append({
                "ruleId": "ELF-HARDENING-LOW",
                "level": "warning",
                "message": {
                    "text": f"ELF64 binary {b['path']} scored {b['score']}/100 ({b['grade']}): "
                            f"PIE={b['pie']}, NX={b['nx']}, RELRO={b['relro']}, Canary={b['canary']}, "
                            f"FORTIFY={b['fortify']}, 0-RWX={b['zero_rwx']}."
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": b["path"]}}}],
            })

    for m in mounts.get("mounts", []):
        if not m["hardened"]:
            results.append({
                "ruleId": "MOUNT-HARDENING",
                "level": "note",
                "message": {
                    "text": f"Mountpoint {m['mountpoint']} missing CIS hardening flags: {', '.join(m['missing'])}."
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/etc/fstab"}}}],
            })

    for s in sockets.get("sockets", []):
        if s["wildcard"]:
            results.append({
                "ruleId": "NET-WILDCARD-LISTEN",
                "level": "warning",
                "message": {
                    "text": f"Wildcard listening socket {s['proto']}://{s['local_addr']}:{s['port']} "
                            f"(PID={s['pid']}, proc={s['process']}). Bind to 127.0.0.1 if internal-only."
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"/proc/net/{s['proto']}"}}}],
            })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Sentinel-Linux",
                    "version": __version__,
                    "informationUri": "https://github.com/jdishongh3/sentinel-linux",
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def export_executive_markdown(
    overall_score: int,
    cis: dict[str, Any],
    elf: dict[str, Any],
    procs: dict[str, Any],
    mounts: dict[str, Any],
    sockets: dict[str, Any],
    fim: dict[str, Any],
) -> str:
    lines = [
        "# Sentinel-Linux — Defensive Blue-Team Posture & Forensics Report",
        "",
        f"- **Host:** `{cis.get('hostname', 'linux')}` (`Linux {cis.get('kernel', '')} {cis.get('arch', '')}`)",
        f"- **Overall Linux Defense Score:** **{overall_score} / 100**",
        f"- **CIS Kernel Baseline:** `{cis.get('passed', 0)} / {cis.get('total', 20)}` controls passing (`{cis.get('score', 0)}%`)",
        f"- **ELF64 Binary Fleet ({elf.get('directory', '/usr/bin')}):** `{elf.get('scanned', 0)}` binaries audited in `{elf.get('elapsed_ms', 0)} ms` (Avg `{elf.get('avg_score', 0)}/100`)",
        f"- **Userland `/proc` Forensics:** `{procs.get('total', 0)}` processes (`{procs.get('summary', {}).get('seccomp_protected', 0)}` seccomp, `{procs.get('summary', {}).get('with_rwx_pages', 0)}` RWX)",
        f"- **Listening Network Surface:** `{sockets.get('total', 0)}` listeners (`{sockets.get('wildcard_exposed', 0)}` wildcard-exposed)",
        f"- **Merkle FIM Baseline ({fim.get('directory', '')}):** `{fim.get('file_count', 0)}` files | Root `{fim.get('merkle_root', '')[:32]}...`",
        "",
        "## Failing CIS Kernel Controls Requiring Remediation",
        "",
        "| CIS ID | Category | sysctl Key | Observed | Target | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for c in cis.get("checks", []):
        if not c["passed"]:
            lines.append(
                f"| `{c['cis_id']}` | {c['category']} | `{c['key']}` | `{c['value']}` | {c['target']} | `{c['remediation_line']}` |"
            )
    return "\n".join(lines) + "\n"
