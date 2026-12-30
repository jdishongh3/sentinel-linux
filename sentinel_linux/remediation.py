"""Automated Blue-Team Hardening Blueprint, systemd Sandbox, SARIF 2.1.0 & Markdown Exporters."""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from sentinel_linux import __version__

_SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9@._:-]+$")


def atomic_write_text(dest: Path, text: str) -> None:
    """Crash-safe atomic UTF-8 file write via same-directory temp file + fsync + os.replace."""
    dest_path = Path(dest)
    parent = dest_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=f".{dest_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def _single_line(val: Any) -> str:
    return str(val).replace("\r", " ").replace("\n", " ")


def _md_cell(val: Any) -> str:
    return _single_line(val).replace("|", "\\|")


def _sarif_uri(path: str) -> str:
    return quote(path, safe="/:@-._~")


def generate_sysctl_dropin(cis: dict[str, Any]) -> str:
    failing = [c for c in cis.get("checks", []) if not c["passed"]]
    host = _single_line(cis.get("hostname", "linux"))
    kernel = _single_line(cis.get("kernel", ""))
    lines = [
        "# ============================================================================",
        f"# Sentinel-Linux v{__version__} — Automated CIS Linux Kernel Hardening Drop-In",
        f"# Target Host: {host} (Linux {kernel})",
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
            lines.append(
                f"# [{_single_line(c['cis_id'])} | {_single_line(c['category'])}] "
                f"Observed={_single_line(c['value'])} -> Target={_single_line(c['target'])}"
            )
            lines.append(_single_line(c["remediation_line"]))
            lines.append("")
    return "\n".join(lines) + "\n"


def generate_systemd_sandbox_dropin(service_name: str = "enterprise-agent.service") -> str:
    clean_name = service_name.strip()
    if not clean_name or ".." in clean_name or "/" in clean_name or not _SAFE_SERVICE_RE.fullmatch(clean_name):
        raise ValueError(f"Invalid systemd service unit name: {service_name!r}")
    return f"""# ============================================================================
# Sentinel-Linux v{__version__} — Hardened systemd Service Sandboxing Drop-In
# Deploy to: /etc/systemd/system/{clean_name}.d/10-sentinel-sandbox.conf
# Verify exposure score via: systemd-analyze security {clean_name}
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
    rules_by_id: dict[str, dict[str, Any]] = {}

    def _register_rule(rule_id: str, short_desc: str, default_level: str) -> None:
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": default_level},
            }

    for c in cis.get("checks", []):
        if not c["passed"]:
            _register_rule(
                c["cis_id"],
                f"CIS Kernel Control {c['key']} ({c['category']})",
                "warning",
            )
            results.append({
                "ruleId": c["cis_id"],
                "level": "warning",
                "message": {
                    "text": f"CIS Kernel Control {c['key']} = '{c['value']}' (target: {c['target']}). "
                            f"Apply: {c['remediation_line']}"
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": _sarif_uri(f"sysctl/{c['key']}")}}}],
            })

    for b in elf.get("binaries", []):
        if b["score"] < 80:
            _register_rule(
                "ELF-HARDENING-LOW",
                "ELF64 binary scored below 80/100 exploit-mitigation hardening threshold",
                "warning",
            )
            results.append({
                "ruleId": "ELF-HARDENING-LOW",
                "level": "warning",
                "message": {
                    "text": f"ELF64 binary {b['path']} scored {b['score']}/100 ({b['grade']}): "
                            f"PIE={b['pie']}, NX={b['nx']}, RELRO={b['relro']}, Canary={b['canary']}, "
                            f"FORTIFY={b['fortify']}, 0-RWX={b['zero_rwx']}."
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": _sarif_uri(b["path"])}}}],
            })

    for m in mounts.get("mounts", []):
        if not m["hardened"]:
            _register_rule(
                "MOUNT-HARDENING",
                "Mountpoint is missing recommended CIS noexec/nosuid/nodev flags",
                "note",
            )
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
            _register_rule(
                "NET-WILDCARD-LISTEN",
                "Listening socket is bound to a wildcard address (0.0.0.0 / ::)",
                "warning",
            )
            results.append({
                "ruleId": "NET-WILDCARD-LISTEN",
                "level": "warning",
                "message": {
                    "text": f"Wildcard listening socket {s['proto']}://{s['local_addr']}:{s['port']} "
                            f"(PID={s['pid']}, proc={s['process']}). Bind to 127.0.0.1 if internal-only."
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": _sarif_uri(f"/proc/net/{s['proto']}")}}}],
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
                    "rules": list(rules_by_id.values()),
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
        f"- **Host:** `{_single_line(cis.get('hostname', 'linux'))}` (`Linux {_single_line(cis.get('kernel', ''))} {_single_line(cis.get('arch', ''))}`)",
        f"- **Overall Linux Defense Score:** **{overall_score} / 100**",
        f"- **CIS Kernel Baseline:** `{cis.get('passed', 0)} / {cis.get('total', 20)}` controls passing (`{cis.get('score', 0)}%`)",
        f"- **ELF64 Binary Fleet ({_single_line(elf.get('directory', '/usr/bin'))}):** `{elf.get('scanned', 0)}` binaries audited in `{elf.get('elapsed_ms', 0)} ms` (Avg `{elf.get('avg_score', 0)}/100`)",
        f"- **Userland `/proc` Forensics:** `{procs.get('total', 0)}` processes (`{procs.get('summary', {}).get('seccomp_protected', 0)}` seccomp, `{procs.get('summary', {}).get('with_rwx_pages', 0)}` RWX)",
        f"- **Listening Network Surface:** `{sockets.get('total', 0)}` listeners (`{sockets.get('wildcard_exposed', 0)}` wildcard-exposed)",
        f"- **Merkle FIM Baseline ({_single_line(fim.get('directory', ''))}):** `{fim.get('file_count', 0)}` files | Root `{_single_line(fim.get('merkle_root', ''))[:32]}...`",
        "",
        "## Failing CIS Kernel Controls Requiring Remediation",
        "",
        "| CIS ID | Category | sysctl Key | Observed | Target | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for c in cis.get("checks", []):
        if not c["passed"]:
            lines.append(
                f"| `{_md_cell(c['cis_id'])}` | {_md_cell(c['category'])} | `{_md_cell(c['key'])}` | "
                f"`{_md_cell(c['value'])}` | {_md_cell(c['target'])} | `{_md_cell(c['remediation_line'])}` |"
            )
    return "\n".join(lines) + "\n"
