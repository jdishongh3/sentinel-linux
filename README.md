# Sentinel-Linux (`v1.0.0`)

**Real-Time Linux Kernel Defense, Native C++20 ELF64 Binary Hardening, Live `/proc` Forensics & RFC 6962 Merkle FIM PyQt6 Desktop Workstation**

[![Sentinel-Linux CI](https://github.com/jdishongh3/sentinel-linux/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/sentinel-linux/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![C++20 Core](https://img.shields.io/badge/Core-C%2B%2B20%20Zero--Dep%20FFI-0ea5e9.svg)](#dual-core-architecture)
[![Self-Audit](https://img.shields.io/badge/ELF64%20Self--Audit-100%2F100%20(A%2B%20CET)-10b981.svg)](#verified-self-hardening--benchmarks)
[![PyQt6 Workstation](https://img.shields.io/badge/Desktop-Native%20Linux%20PyQt6%20GUI-38bdf8.svg)](#live-linux-desktop-gui-workspaces)

> **Live Interactive Portals:**  
> **[Explore Live Linux GUI Showcase →](https://jdishongh3.github.io/sentinel-linux/)** | **[Launch Interactive CIS & systemd Hardening Lab →](https://jdishongh3.github.io/sentinel-linux/hardening-lab.html)** | **[View GCC/Clang ASan+UBSan & Telemetry Report →](https://jdishongh3.github.io/sentinel-linux/report.html)**

---

## Executive Overview

**Sentinel-Linux** is a **100% strictly defensive** Linux blue-team desktop workstation and CLI platform combining a **zero-dependency, hardened native C++20 telemetry engine (`libsentinel_core.so`, `205 KB`)** with a **6-workspace native Linux `PyQt6` SOC Mission Control GUI** (`.desktop` launcher + headless CLI).

Instead of shelling out to slow, brittle pipelines of `readelf`, `checksec`, `ps`, `ss`, `netstat`, and `sha256sum`, Sentinel-Linux parses Linux kernel virtual filesystems (`/proc`, `/proc/net`, `/proc/mounts`, `/proc/sys`, `/sys/kernel/security/lsm`) and raw **ELF64 binary structures (`Elf64_Ehdr`, `Elf64_Phdr`, `PT_DYNAMIC`, `DT_STRTAB -> PT_LOAD`, `PT_GNU_PROPERTY`)** directly in memory via a hardened C++20 shared library with **zero subprocesses**, **zero third-party C++ dependencies**, and **strictly read-only host inspection**.

- **Layer 20** of the **[22-Layer Vertical Security Architecture](https://github.com/jdishongh3)** *(Bare-Metal Silicon → Machine-Checked Lean 4 Formal Proofs)*.
- **100 / 100 (`A+`) ELF64 Self-Hardening:** `libsentinel_core.so` audits itself and achieves a perfect score across all 8 binary mitigations, including **Intel CET Indirect Branch Tracking (`IBT`) & Shadow Stack (`SHSTK`)**, Full RELRO, PIE, NX, Stack Canary, `_FORTIFY_SOURCE=3`, `0` RWX segments, and Safe RPATH.
- **Dual-Compiler Memory Safety:** Verified with `-Wall -Wextra -Werror -pedantic -fsanitize=address,undefined` under both **GCC 16.2** and **Clang 21.1.8** (`6/6` native tests clean on every commit in CI).
- **Safe by Architecture:** Zero exploit payloads, zero root mutations. All remediation artifacts (`99-sentinel-hardening.conf` `sysctl`, `10-sentinel-sandbox.conf` `systemd` unit drop-in, SARIF 2.1.0, Executive Markdown) are export-only for review and change control, and the Merkle FIM tamper demo runs inside an ephemeral `/tmp` sandbox.

---

## Live Linux Desktop GUI Workspaces

All screenshots below were captured live at `1520×920` from the native Linux `PyQt6` desktop application running against a real `x86_64` Linux host (`Linux 7.2.15+kali-amd64`).

### 1. Defense Command Center (Composite Score Rings, 8-Control ELF64 Matrix & 20-Control CIS Kernel Baseline)
![Sentinel-Linux Workspace 1 — Defense Command Center](docs/screenshots/ws1_defense_command.png)

### 2. Live `/proc` Userland Process Forensics (Seccomp, NoNewPrivs, `CapEff`, RWX Maps & Deleted/Memfd Risk Scoring)
![Sentinel-Linux Workspace 2 — Live /proc Process Forensics](docs/screenshots/ws2_proc_forensics.png)

### 3. Native C++20 ELF64 Binary Hardening Fleet Auditor (`120` `/usr/bin` Binaries in `27.9 ms`)
![Sentinel-Linux Workspace 3 — ELF64 Binary Fleet Auditor](docs/screenshots/ws3_elf_fleet.png)

### 4. Listening Sockets (`/proc/net`), Mount Hardening (`/proc/mounts`) & Persistence / SUID Surface Triage
![Sentinel-Linux Workspace 4 — Sockets, Mounts & Persistence Triage](docs/screenshots/ws4_sockets_mounts.png)

### 5. RFC 6962 Domain-Separated SHA-256 Merkle FIM & Isolated 4-Event Tamper Drift Detection
![Sentinel-Linux Workspace 5 — RFC 6962 Merkle FIM Drift Detection](docs/screenshots/ws5_merkle_fim.png)

---

## Dual-Core Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                 Linux Host (Strictly Read-Only Interfaces)                   │
│  /proc/[pid]/{status,maps,exe,fd} · /proc/net/{tcp,tcp6,udp,udp6} · /usr/bin │
│  /proc/sys/* · /sys/kernel/security/lsm · /proc/mounts · /etc/ssh · /etc/*   │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ Zero Subprocesses (O_RDONLY / mmap)
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│     Native C++20 Core: native/sentinel-core/libsentinel_core.so (205 KB)     │
│  • sha256_merkle.hpp : From-scratch FIPS 180-4 SHA-256 + RFC 6962 Merkle Tree│
│  • elf_auditor.cpp   : Section-independent ELF64 + PT_GNU_PROPERTY (CET)     │
│  • proc_net_fs.cpp   : Userland /proc forensics, socket-to-PID, Merkle FIM   │
│  • sentinel_ffi.cpp  : Hardened C ABI returning canonical UTF-8 JSON         │
│  Compiled with: -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fcf-protection │
│                 -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,ibt,shstk  │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ ctypes C ABI (sentinel_linux/ffi.py)
                                        ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│            Python 3.10+ Backend & Native Linux PyQt6 Workstation             │
│  • cis_auditor.py  : 20 CIS kernel controls, 5 CIS mount checks, SUID triage │
│  • remediation.py  : sysctl drop-in, systemd sandbox, SARIF 2.1.0, Markdown  │
│  • gui/            : 6-workspace PyQt6 SOC UI + custom HiDPI QPainter rings  │
│  • cli.py          : Headless CLI (`audit`, `elf`, `procs`, `fim-demo`, ...) │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Six Integrated Workspaces
| # | Workspace | Shortcut | Core Capabilities |
| :-: | :--- | :-: | :--- |
| **1** | **Defense Command** | `Ctrl+1` | 4 custom HiDPI `QPainter` defense gauges (Overall, CIS Kernel, ELF64 Fleet, Mounts), 8-control ELF64 mitigation bar chart, 20-control live CIS `sysctl` + LSM table |
| **2** | **`/proc` Forensics** | `Ctrl+2` | Real-time userland process telemetry (skips kernel threads), Seccomp mode, `NoNewPrivs`, `CapEff` privilege decoding, live `rwxp` memory mapping detection, deleted/`memfd`/`/tmp` executable alerts, deterministic `0–100` risk scoring |
| **3** | **ELF64 Fleet** | `Ctrl+3` | Native C++20 zero-subprocess ELF64 parser scoring every binary across `PIE`, `NX`, `Full/Partial RELRO`, `Stack Canary`, `FORTIFY_SOURCE`, `0 RWX`, `Intel CET (IBT+SHSTK)`, and `Safe RPATH` — including one-click **Self-Audit** of `libsentinel_core.so` |
| **4** | **Sockets & Mounts** | `Ctrl+4` | Live `/proc/net/{tcp,tcp6,udp,udp6}` listener discovery with `/proc/[pid]/fd` inode attribution, wildcard `0.0.0.0`/`::` flagging, CIS `/proc/mounts` (`noexec`/`nosuid`/`nodev`) check, and read-only `/etc/ld.so.preload`, `cron.d`, `systemd`, `~/.ssh`, and `/usr/bin` SUID triage |
| **5** | **Merkle FIM** | `Ctrl+5` | From-scratch FIPS 180-4 SHA-256 + RFC 6962 domain-separated (`0x00` leaf / `0x01` internal) Binary Merkle Tree snapshots over any directory, plus one-click isolated `/tmp` tamper demo detecting all 4 drift classes (`CONTENT_MODIFIED`, `PERM_DRIFT`, `ADDED`, `DELETED`) |
| **6** | **Hardening Blueprints** | `Ctrl+6` | Export-only generator for host-tailored `/etc/sysctl.d/99-sentinel-hardening.conf`, hardened `systemd` sandboxing drop-in (`10-sentinel-sandbox.conf`), **SARIF 2.1.0** (GitHub Code Scanning ready), and Executive Markdown |

---

## Verified Self-Hardening & Benchmarks

Measured live on `Linux 7.2.15+kali-amd64 (x86_64)` with `g++ 16.2.0`, `clang++ 21.1.8`, `Python 3.14.10`, and `PyQt6 6.12.1`:

| Verification Target | Verified Result | Details |
| :--- | :--- | :--- |
| **`libsentinel_core.so` ELF64 Self-Audit** | **`100 / 100 (A+)`** (`0.24 ms`) | `PIE=true`, `NX=true`, `RELRO=Full`, `Canary=true`, `FORTIFY=true`, `0-RWX=true`, **`CET IBT=true`**, **`CET SHSTK=true`**, `Safe RPATH=true` (`205 KB`) |
| **Native C++20 Sanitizer Suite (GCC 16.2)** | **`6 / 6 PASS`** | `-std=c++20 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined` — `0` errors, `0` leaks |
| **Native C++20 Sanitizer Suite (Clang 21.1.8)** | **`6 / 6 PASS`** | `-std=c++20 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined` — `0` errors, `0` leaks |
| **Python Backend + 6-Workspace PyQt6 GUI Suite** | **`5 / 5 PASS`** (`0.86 s`) | Full offscreen Qt6 launch, workspace switching, self-audit `A+` assertion, SARIF 2.1.0 & 4-event FIM verification |
| **ELF64 Fleet Scan (`/usr/bin`, `120` binaries)** | **`27.92 ms`** (`~4,298 bin/s`) | Avg `90.3/100` (`PIE=115`, `NX=120`, `Full RELRO=109`, `Canary=112`, `FORTIFY=101`, `0-RWX=120`, `Safe RPATH=120`) |
| **Live `/proc` Forensics (`174` userland procs)** | **`47.75 ms`** (`~3,644 proc/s`) | `49` seccomp-protected, `55` `NoNewPrivs`, `32` with live `rwxp` mappings, `0` deleted/`memfd` executables |
| **RFC 6962 Merkle FIM Tamper Sandbox** | **`4 / 4 Drift Classes Caught`** | Detects `CONTENT_MODIFIED`, `PERM_DRIFT` (`0600 -> 0666`), `ADDED`, and `DELETED` with root divergence |

---

## Quick Start (Linux Desktop & Headless CLI)

### 1. Build Native C++20 Core & Install Desktop Launcher
```bash
git clone https://github.com/jdishongh3/sentinel-linux.git
cd sentinel-linux

# Build hardened libsentinel_core.so, run GCC ASan+UBSan self-tests,
# and install ~/.local/bin/sentinel-linux + freedesktop.org .desktop entry
./install.sh

# Launch the 6-workspace native Linux PyQt6 desktop workstation
sentinel-linux gui
```

### 2. Headless CLI & CI Automation
```bash
# Full read-only CIS kernel, mount, persistence, socket, /proc, ELF64 & Merkle FIM JSON audit
./bin/sentinel-linux audit

# Audit ELF64 hardening of any binary directory (zero subprocesses)
./bin/sentinel-linux elf native/sentinel-core
./bin/sentinel-linux elf /usr/bin --max 120

# Live userland /proc forensics & /proc/net listening socket attribution
./bin/sentinel-linux procs
./bin/sentinel-linux sockets

# Safe isolated Merkle FIM tamper-detection simulation in /tmp
./bin/sentinel-linux fim-demo

# Export review-ready hardening blueprints & SARIF 2.1.0
./bin/sentinel-linux blueprint --format sysctl   --out 99-sentinel-hardening.conf
./bin/sentinel-linux blueprint --format systemd  --out 10-sentinel-sandbox.conf
./bin/sentinel-linux blueprint --format sarif    --out sentinel-linux.sarif.json
./bin/sentinel-linux blueprint --format markdown --out sentinel-linux-report.md
```

### 3. Run All Native & Headless GUI Tests Locally
```bash
make -C native/sentinel-core CXX=g++ test
make -C native/sentinel-core CXX=clang++ test
make -C native/sentinel-core all
QT_QPA_PLATFORM=offscreen PYTHONPATH=. python3 -m unittest discover -s tests -v
```

---

## Repository Layout

```text
sentinel-linux/
├── native/sentinel-core/
│   ├── sha256_merkle.hpp       # From-scratch FIPS 180-4 SHA-256 + RFC 6962 Merkle Tree + JSON helpers
│   ├── elf_auditor.cpp         # Zero-subprocess ELF64 + PT_GNU_PROPERTY (Intel CET) hardening engine
│   ├── proc_net_fs.cpp         # /proc forensics, /proc/net socket attribution & Merkle FIM snapshotter
│   ├── sentinel_ffi.cpp        # Hardened C ABI exported from libsentinel_core.so
│   ├── test_core.cpp           # 6-check native test suite (GCC + Clang ASan/UBSan verified)
│   └── Makefile                # Hardened C++20 build (+CET IBT/SHSTK, Full RELRO, FORTIFY_SOURCE=3)
├── sentinel_linux/
│   ├── ffi.py                  # ctypes bridge + isolated Merkle FIM tamper sandbox
│   ├── cis_auditor.py          # 20-control CIS Linux kernel baseline, mount & persistence triage
│   ├── remediation.py          # sysctl drop-in, systemd sandbox, SARIF 2.1.0 & Markdown exporters
│   ├── cli.py                  # Unified CLI & PyQt6 launcher
│   └── gui/
│       ├── main_window.py      # 6-workspace PyQt6 Blue-Team Mission Control window
│       ├── widgets.py          # Custom HiDPI QPainter score rings, stat tiles & ELF bar matrix
│       └── theme.py            # Emerald / Steel SOC dark desktop stylesheet
├── packaging/
│   ├── sentinel-linux.desktop  # Freedesktop.org Linux application menu entry
│   └── sentinel-linux.svg      # Vector Linux desktop application icon
├── tests/
│   └── test_sentinel_linux.py  # End-to-end backend + headless 6-workspace Qt6 GUI tests
├── docs/
│   ├── index.html              # Live GitHub Pages GUI showcase & architecture portal
│   ├── hardening-lab.html      # Interactive CIS Kernel, Mount & systemd Blueprint Simulator
│   ├── report.html             # Verified GCC/Clang ASan+UBSan & live telemetry report
│   └── screenshots/            # 5 live-captured 1520×920 PyQt6 Linux desktop screenshots
├── bin/sentinel-linux          # Zero-install executable wrapper
├── install.sh                  # One-command Linux build, test & desktop launcher installer
└── .github/workflows/ci.yml    # Dual-compiler ASan/UBSan + A+ self-audit + offscreen PyQt6 CI
```

---

## Author & Vertical Security Portfolio

Authored by **Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher, and Author of ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (149 pp., ISBN `979-8-1541-3749-9`).

Explore the complete **[22-Layer Vertical Security Architecture on `@jdishongh3`](https://github.com/jdishongh3)** spanning bare-metal x86-64 Assembly (`sigil-asm`, `anvil-asm`, `razor-asm`, `lattice-asm`, `signet-pq-asm`), Linux Kernel & C/C++20/Java/Rust/Zig/Go/ABAP+COBOL defensive systems (`agentcage`, `ironvm-c`, `laminar-cpp`, `bytewarden-java`, `vanguard-pq`, **`sentinel-linux`**), and mechanized Lean 4 formal verification (`proofgate-lean`).
