# Security Policy & Strictly Defensive Scope

## Defensive Blue-Team Design Guarantees

`jdishongh3/sentinel-linux` is a **100% defensive Linux runtime telemetry, ELF64 binary hardening, CIS baseline auditing, and Merkle-rooted File Integrity Monitoring (FIM) workstation**.

By design, Sentinel-Linux enforces the following safety invariants:

1. **Zero Offensive / Exploit Functionality:** This repository contains no exploit payloads, credential-extraction modules, offensive scanners, or privilege-escalation utilities.
2. **Strictly Read-Only Host Inspection:** All kernel (`/proc/sys`, `/sys/kernel/security/lsm`, `/proc/mounts`), process (`/proc/[pid]/status`, `/proc/[pid]/maps`, `/proc/[pid]/exe`), network (`/proc/net/{tcp,tcp6,udp,udp6}`), persistence (`/etc/ld.so.preload`, `/etc/cron.d`, `/etc/systemd/system`, `/usr/bin` SUID flags), and ELF64 directory inspections run with standard unprivileged read-only file descriptors (`O_RDONLY`) and zero subprocesses.
3. **Export-Only Hardening Blueprints:** Generated `/etc/sysctl.d/99-sentinel-hardening.conf` and `systemd` unit sandboxing drop-ins (`10-sentinel-sandbox.conf`) are exported for operator review and change-control approval — Sentinel-Linux never silently mutates live root configuration.
4. **Isolated FIM Drift Sandbox:** The built-in Merkle FIM tamper-detection simulation operates strictly inside a fresh ephemeral `/tmp/sentinel_fim_demo_*` directory that is removed automatically upon completion.
5. **Memory-Safe Hardened Native Core:** `native/sentinel-core/libsentinel_core.so` is compiled with `-Wall -Wextra -Werror -pedantic -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fcf-protection=full -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,ibt -Wl,-z,shstk`, scores `100/100 (A+)` on its own ELF64 audit, and is continuously verified under both GCC and Clang with AddressSanitizer + UndefinedBehaviorSanitizer.

## Reporting a Vulnerability

If you discover a memory-safety issue in the native C++20 ELF64 / `/proc` parser, a false-negative condition in the Merkle FIM comparator, or a GUI/CLI bug with security impact, please open a private GitHub Security Advisory at:

`https://github.com/jdishongh3/sentinel-linux/security/advisories/new`
