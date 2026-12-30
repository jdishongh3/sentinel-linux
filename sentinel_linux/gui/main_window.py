"""Sentinel-Linux: 6-Workspace Native Linux PyQt6 Defensive Blue-Team Desktop Workstation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel_linux import __version__
from sentinel_linux.cis_auditor import (
    audit_cis_kernel_baseline,
    audit_mount_hardening,
    audit_persistence_and_suid_surface,
    compute_overall_defense_score,
)
from sentinel_linux.ffi import SentinelNativeCore, diff_fim_snapshots
from sentinel_linux.gui.theme import BLUE_TEAM_QSS
from sentinel_linux.gui.widgets import DefenseScoreRingWidget, ElfHardeningBarWidget, StatTile
from sentinel_linux.remediation import (
    atomic_write_text,
    export_executive_markdown,
    export_sarif_2_1_0,
    generate_sysctl_dropin,
    generate_systemd_sandbox_dropin,
)


def _cell(text: str, color: str | None = None, align: Qt.AlignmentFlag = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter) -> QTableWidgetItem:
    it = QTableWidgetItem(text)
    it.setTextAlignment(align)
    it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
    if color:
        it.setForeground(QColor(color))
    return it


class SentinelMainWindow(QMainWindow):
    """6-Workspace Native Linux PyQt6 Defensive Blue-Team Command Center."""

    def __init__(self, core: SentinelNativeCore | None = None) -> None:
        super().__init__()
        self.setWindowTitle(f"Sentinel-Linux v{__version__} — Defensive Kernel, ELF64 & Forensics Workstation")
        self.resize(1520, 920)
        self.setStyleSheet(BLUE_TEAM_QSS)

        self.core = core or SentinelNativeCore()
        self.last_cis: dict[str, Any] = {}
        self.last_mounts: dict[str, Any] = {}
        self.last_persist: dict[str, Any] = {}
        self.last_elf: dict[str, Any] = {}
        self.last_procs: dict[str, Any] = {}
        self.last_sockets: dict[str, Any] = {}
        self.fim_baseline: dict[str, Any] = {}
        self.fim_current: dict[str, Any] = {}
        self.last_overall: int = 0
        self.nav_buttons: list[QPushButton] = []

        self._build_ui()
        self._bind_shortcuts()
        self.action_refresh_all()

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Left Navigation Rail
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(268)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(14, 18, 14, 14)
        sb.setSpacing(8)

        brand = QLabel("SENTINEL-LINUX")
        brand.setObjectName("BrandTitle")
        sub = QLabel(f"v{__version__} • Blue-Team Linux Defense")
        sub.setObjectName("BrandSub")
        badge = QLabel("C++20 CORE ONLINE • 0 DEPS\nELF64 A+ (CET) • ASan+UBSan")
        badge.setObjectName("CoreBadge")

        sb.addWidget(brand)
        sb.addWidget(sub)
        sb.addSpacing(4)
        sb.addWidget(badge)
        sb.addSpacing(12)

        nav_specs = [
            ("1. Defense Command Center", "Ctrl+1"),
            ("2. Live /proc Forensics", "Ctrl+2"),
            ("3. ELF64 Hardening Fleet", "Ctrl+3"),
            ("4. Sockets, Mounts && Persist", "Ctrl+4"),
            ("5. Merkle FIM Integrity Lab", "Ctrl+5"),
            ("6. Hardening Blueprints", "Ctrl+6"),
        ]
        for idx, (label, sc) in enumerate(nav_specs):
            btn = QPushButton(label)
            btn.setToolTip(f"Switch to {label.replace('&&', '&')} ({sc})")
            btn.setProperty("class", "navBtn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, i=idx: self.switch_workspace(i))
            self.nav_buttons.append(btn)
            sb.addWidget(btn)

        sb.addStretch(1)

        qhdr = QLabel("BLUE-TEAM ACTIONS")
        qhdr.setStyleSheet("color:#64748b;font-size:10px;font-weight:700;letter-spacing:0.8px;")
        sb.addWidget(qhdr)

        btn_ref = QPushButton("Full Live Host Rescan")
        btn_ref.setProperty("class", "primaryBtn")
        btn_ref.clicked.connect(self.action_refresh_all)
        sb.addWidget(btn_ref)

        btn_fim = QPushButton("Run FIM Tamper Sandbox")
        btn_fim.setProperty("class", "infoBtn")
        btn_fim.clicked.connect(self.action_jump_fim_sandbox)
        sb.addWidget(btn_fim)

        btn_exp = QPushButton("Generate sysctl Blueprint")
        btn_exp.setProperty("class", "ghostBtn")
        btn_exp.clicked.connect(lambda: self.switch_workspace(5))
        sb.addWidget(btn_exp)

        sb.addSpacing(8)
        foot = QLabel("@jdishongh3 • Layer 19\nC++20 FFI + PyQt6 Linux")
        foot.setStyleSheet("color:#475569;font-size:10px;font-family:'DejaVu Sans Mono',monospace;")
        sb.addWidget(foot)

        outer.addWidget(sidebar)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_ws_dashboard())
        self.stack.addWidget(self._build_ws_processes())
        self.stack.addWidget(self._build_ws_elf())
        self.stack.addWidget(self._build_ws_surface())
        self.stack.addWidget(self._build_ws_fim())
        self.stack.addWidget(self._build_ws_blueprints())
        outer.addWidget(self.stack, 1)

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.switch_workspace(0)

    def _bind_shortcuts(self) -> None:
        for i in range(6):
            QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self).activated.connect(lambda idx=i: self.switch_workspace(idx))
        QShortcut(QKeySequence("Ctrl+R"), self).activated.connect(self.action_refresh_all)

    def switch_workspace(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, btn in enumerate(self.nav_buttons):
            btn.setProperty("active", "true" if i == idx else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if idx == 5:
            self.action_refresh_blueprint()

    # =========================================================================
    # Workspace 1: Defense Command Center
    # =========================================================================

    def _build_ws_dashboard(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(14)

        top = QHBoxLayout()
        hdr = QLabel("Linux Host Defense & Runtime Posture Command Center (Read-Only)")
        hdr.setProperty("class", "sectionTitle")
        top.addWidget(hdr)
        top.addStretch(1)
        self.lbl_host = QLabel("Linux Host")
        self.lbl_host.setStyleSheet(
            "background:#0f1829;border:1px solid #243554;border-radius:6px;padding:4px 10px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:11px;color:#34d399;"
        )
        top.addWidget(self.lbl_host)
        v.addLayout(top)

        rings = QHBoxLayout()
        rings.setSpacing(12)
        self.ring_overall = DefenseScoreRingWidget("Overall Defense", "#10b981")
        self.ring_cis = DefenseScoreRingWidget("CIS Kernel (20)", "#38bdf8")
        self.ring_elf = DefenseScoreRingWidget("ELF64 Fleet Avg", "#a78bfa")
        self.ring_mounts = DefenseScoreRingWidget("Mount Hardening", "#f59e0b")
        rings.addWidget(self.ring_overall)
        rings.addWidget(self.ring_cis)
        rings.addWidget(self.ring_elf)
        rings.addWidget(self.ring_mounts)
        v.addLayout(rings)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_procs = StatTile("Userland Processes", "—", "/proc live forensics", "#38bdf8")
        self.tile_rwx = StatTile("RWX / Seccomp Ratio", "—", "Memory protection posture", "#a78bfa")
        self.tile_socks = StatTile("Listening Sockets", "—", "/proc/net live attribution", "#f59e0b")
        self.tile_fim = StatTile("Merkle FIM Baseline", "—", "SHA-256 RFC 6962 root", "#10b981")
        tiles.addWidget(self.tile_procs)
        tiles.addWidget(self.tile_rwx)
        tiles.addWidget(self.tile_socks)
        tiles.addWidget(self.tile_fim)
        v.addLayout(tiles)

        self.elf_bar_widget = ElfHardeningBarWidget()
        v.addWidget(self.elf_bar_widget)

        self.tbl_cis_summary = QTableWidget(0, 6)
        self.tbl_cis_summary.setHorizontalHeaderLabels(["CIS ID", "Category", "Kernel / sysctl Parameter", "Observed", "CIS Target", "Status"])
        self.tbl_cis_summary.setColumnWidth(0, 92)
        self.tbl_cis_summary.setColumnWidth(1, 96)
        self.tbl_cis_summary.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_cis_summary.setColumnWidth(3, 120)
        self.tbl_cis_summary.setColumnWidth(4, 195)
        self.tbl_cis_summary.setColumnWidth(5, 76)
        self.tbl_cis_summary.setAlternatingRowColors(True)
        v.addWidget(self.tbl_cis_summary, 1)
        return page

    # =========================================================================
    # Workspace 2: Live /proc Process Forensics & Memory-Protection Inspector
    # =========================================================================

    def _build_ws_processes(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Live Linux /proc Process Forensics, Seccomp, Capabilities & RWX Memory Inspector")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        bar = QHBoxLayout()
        self.txt_proc_filter = QLineEdit()
        self.txt_proc_filter.setPlaceholderText("Filter by process name, PID, or executable path...")
        self.txt_proc_filter.textChanged.connect(self._render_proc_table)
        bar.addWidget(self.txt_proc_filter, 1)

        self.chk_rwx_only = QCheckBox("RWX Pages Only")
        self.chk_rwx_only.stateChanged.connect(self._render_proc_table)
        bar.addWidget(self.chk_rwx_only)

        self.chk_elevated_only = QCheckBox("Elevated/High Risk Only")
        self.chk_elevated_only.stateChanged.connect(self._render_proc_table)
        bar.addWidget(self.chk_elevated_only)

        btn_rescan = QPushButton("Rescan /proc (C++20)")
        btn_rescan.setProperty("class", "primaryBtn")
        btn_rescan.clicked.connect(self.action_scan_processes)
        bar.addWidget(btn_rescan)
        v.addLayout(bar)

        self.lbl_proc_banner = QLabel("—")
        self.lbl_proc_banner.setStyleSheet(
            "background:#0b1220;border:1px solid #1b2b46;border-radius:8px;padding:8px 12px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:12px;color:#7dd3fc;"
        )
        v.addWidget(self.lbl_proc_banner)

        self.tbl_procs = QTableWidget(0, 10)
        self.tbl_procs.setHorizontalHeaderLabels([
            "PID", "PPID", "UID", "Process Name", "Seccomp", "NoNewPrivs", "RWX", "CapEff", "Risk", "Executable Path",
        ])
        self.tbl_procs.setColumnWidth(0, 68)
        self.tbl_procs.setColumnWidth(1, 68)
        self.tbl_procs.setColumnWidth(2, 56)
        self.tbl_procs.setColumnWidth(3, 175)
        self.tbl_procs.setColumnWidth(4, 82)
        self.tbl_procs.setColumnWidth(5, 92)
        self.tbl_procs.setColumnWidth(6, 54)
        self.tbl_procs.setColumnWidth(7, 130)
        self.tbl_procs.setColumnWidth(8, 86)
        self.tbl_procs.horizontalHeader().setSectionResizeMode(9, QHeaderView.ResizeMode.Stretch)
        self.tbl_procs.setAlternatingRowColors(True)
        v.addWidget(self.tbl_procs, 1)
        return page

    # =========================================================================
    # Workspace 3: Native C++20 ELF64 Binary Hardening Fleet Auditor
    # =========================================================================

    def _build_ws_elf(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Native Zero-Dependency C++20 ELF64 Binary Hardening Fleet Auditor")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Target Binary / Dir:"))
        self.txt_elf_dir = QLineEdit("/usr/bin")
        bar.addWidget(self.txt_elf_dir, 1)

        btn_browse = QPushButton("Browse...")
        btn_browse.setProperty("class", "ghostBtn")
        btn_browse.clicked.connect(self.action_browse_elf_dir)
        bar.addWidget(btn_browse)

        btn_self = QPushButton("Audit libsentinel_core.so (Self A+)")
        btn_self.setProperty("class", "infoBtn")
        btn_self.clicked.connect(self.action_audit_self_so)
        bar.addWidget(btn_self)

        btn_scan = QPushButton("Audit ELF64 Fleet (C++20)")
        btn_scan.setProperty("class", "primaryBtn")
        btn_scan.clicked.connect(self.action_scan_elf)
        bar.addWidget(btn_scan)
        v.addLayout(bar)

        self.lbl_elf_banner = QLabel("—")
        self.lbl_elf_banner.setStyleSheet(
            "background:#0b1220;border:1px solid #1b2b46;border-radius:8px;padding:8px 12px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:12px;color:#34d399;"
        )
        v.addWidget(self.lbl_elf_banner)

        self.tbl_elf = QTableWidget(0, 11)
        self.tbl_elf.setHorizontalHeaderLabels([
            "Binary", "PIE", "NX", "RELRO", "Canary", "FORTIFY", "0-RWX", "CET IBT", "CET SHSTK", "Score", "Grade",
        ])
        self.tbl_elf.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, w in [(1, 60), (2, 60), (3, 76), (4, 72), (5, 78), (6, 68), (7, 78), (8, 86), (9, 64), (10, 62)]:
            self.tbl_elf.setColumnWidth(col, w)
        self.tbl_elf.setAlternatingRowColors(True)
        v.addWidget(self.tbl_elf, 1)
        return page

    # =========================================================================
    # Workspace 4: Network Listening Surface, Mount Hardening & Persistence Triage
    # =========================================================================

    def _build_ws_surface(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Network Listening Surface (/proc/net), Mount Hardening & Persistence Triage")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        split = QSplitter(Qt.Orientation.Vertical)

        self.tbl_sockets = QTableWidget(0, 7)
        self.tbl_sockets.setHorizontalHeaderLabels(["Proto", "Local Bind Address", "Port", "State", "UID", "PID / Owner Process", "Exposure"])
        self.tbl_sockets.setColumnWidth(0, 66)
        self.tbl_sockets.setColumnWidth(1, 185)
        self.tbl_sockets.setColumnWidth(2, 74)
        self.tbl_sockets.setColumnWidth(3, 84)
        self.tbl_sockets.setColumnWidth(4, 62)
        self.tbl_sockets.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.tbl_sockets.setColumnWidth(6, 155)
        self.tbl_sockets.setAlternatingRowColors(True)
        split.addWidget(self.tbl_sockets)

        bot_split = QSplitter(Qt.Orientation.Horizontal)

        self.tbl_mounts = QTableWidget(0, 4)
        self.tbl_mounts.setHorizontalHeaderLabels(["Mountpoint", "FS Type", "Missing CIS Flags", "Status"])
        self.tbl_mounts.setColumnWidth(0, 105)
        self.tbl_mounts.setColumnWidth(1, 86)
        self.tbl_mounts.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_mounts.setColumnWidth(3, 86)
        self.tbl_mounts.setAlternatingRowColors(True)
        bot_split.addWidget(self.tbl_mounts)

        self.tbl_persist = QTableWidget(0, 3)
        self.tbl_persist.setHorizontalHeaderLabels(["Persistence / SUID Surface", "Status", "Read-Only Triage Finding"])
        self.tbl_persist.setColumnWidth(0, 210)
        self.tbl_persist.setColumnWidth(1, 78)
        self.tbl_persist.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_persist.setAlternatingRowColors(True)
        bot_split.addWidget(self.tbl_persist)

        bot_split.setSizes([520, 680])
        split.addWidget(bot_split)
        split.setSizes([340, 340])
        v.addWidget(split, 1)
        return page

    # =========================================================================
    # Workspace 5: Merkle-Rooted File Integrity Monitor (FIM) & Safe Tamper Sandbox
    # =========================================================================

    def _build_ws_fim(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Cryptographic File Integrity Monitor (FIM) — Native C++20 FIPS 180-4 SHA-256 + RFC 6962 Merkle Tree")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Watched Directory:"))
        self.txt_fim_dir = QLineEdit("/etc/ssh")
        bar.addWidget(self.txt_fim_dir, 1)

        btn_base = QPushButton("Capture Merkle Baseline")
        btn_base.setProperty("class", "primaryBtn")
        btn_base.clicked.connect(self.action_capture_fim_baseline)
        bar.addWidget(btn_base)

        btn_verify = QPushButton("Verify Live Integrity")
        btn_verify.setProperty("class", "infoBtn")
        btn_verify.clicked.connect(self.action_verify_fim)
        bar.addWidget(btn_verify)

        btn_demo = QPushButton("Run Isolated Sandbox Drift Demo")
        btn_demo.setProperty("class", "warnBtn")
        btn_demo.clicked.connect(self.action_run_fim_sandbox_demo)
        bar.addWidget(btn_demo)
        v.addLayout(bar)

        self.lbl_fim_verdict = QLabel("—")
        self.lbl_fim_verdict.setStyleSheet(
            "background:#0b1220;border:1px solid #1b2b46;border-radius:8px;padding:10px 14px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:12px;font-weight:700;color:#34d399;"
        )
        v.addWidget(self.lbl_fim_verdict)

        split = QSplitter(Qt.Orientation.Vertical)
        self.tbl_fim_diff = QTableWidget(0, 4)
        self.tbl_fim_diff.setHorizontalHeaderLabels(["File Path", "Integrity Event", "Baseline Commitment", "Current Observed State"])
        self.tbl_fim_diff.setColumnWidth(0, 240)
        self.tbl_fim_diff.setColumnWidth(1, 165)
        self.tbl_fim_diff.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_fim_diff.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.tbl_fim_diff.setAlternatingRowColors(True)
        split.addWidget(self.tbl_fim_diff)

        self.tbl_fim_files = QTableWidget(0, 4)
        self.tbl_fim_files.setHorizontalHeaderLabels(["Baselined File", "Mode", "Size (B)", "FIPS 180-4 SHA-256 Digest"])
        self.tbl_fim_files.setColumnWidth(0, 280)
        self.tbl_fim_files.setColumnWidth(1, 78)
        self.tbl_fim_files.setColumnWidth(2, 95)
        self.tbl_fim_files.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.tbl_fim_files.setAlternatingRowColors(True)
        split.addWidget(self.tbl_fim_files)
        split.setSizes([260, 340])
        v.addWidget(split, 1)
        return page

    # =========================================================================
    # Workspace 6: Automated Hardening Blueprints & SARIF Exporter
    # =========================================================================

    def _build_ws_blueprints(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Automated Blue-Team Hardening Blueprints (sysctl, systemd Sandbox, SARIF 2.1.0 & Markdown)")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        bar = QHBoxLayout()
        self.cmb_bp = QComboBox()
        self.cmb_bp.addItem("Tailored CIS Kernel Hardening Drop-In (99-sentinel-hardening.conf)", "sysctl")
        self.cmb_bp.addItem("Hardened systemd Service Sandboxing Drop-In (10-sentinel-sandbox.conf)", "systemd")
        self.cmb_bp.addItem("SARIF 2.1.0 Defensive Posture Findings (JSON)", "sarif")
        self.cmb_bp.addItem("Executive Blue-Team Audit Report (Markdown)", "markdown")
        self.cmb_bp.currentIndexChanged.connect(self.action_refresh_blueprint)
        bar.addWidget(self.cmb_bp, 1)

        btn_save = QPushButton("Export Blueprint to Disk")
        btn_save.setProperty("class", "primaryBtn")
        btn_save.clicked.connect(self.action_save_blueprint)
        bar.addWidget(btn_save)
        v.addLayout(bar)

        self.txt_bp = QPlainTextEdit()
        self.txt_bp.setReadOnly(True)
        v.addWidget(self.txt_bp, 1)
        return page

    # =========================================================================
    # Live Actions & Refresh Pipeline
    # =========================================================================

    def action_refresh_all(self) -> None:
        self.last_cis = audit_cis_kernel_baseline()
        self.last_mounts = audit_mount_hardening()
        self.last_persist = audit_persistence_and_suid_surface()
        self.last_sockets = self.core.inspect_sockets()
        self.action_scan_elf()
        self.action_scan_processes()
        self.action_capture_fim_baseline()
        self._render_dashboard_and_surface()
        self.action_refresh_blueprint()
        self.status_bar.showMessage(
            f"Sentinel-Linux v{__version__} Ready | Core: {self.core.lib_path.name} (C++20) | "
            f"Overall Defense: {self.last_overall}/100 | "
            f"ELF64 Audited: {self.last_elf.get('scanned', 0)} | Procs: {self.last_procs.get('total', 0)}"
        )

    def _render_dashboard_and_surface(self) -> None:
        self.last_overall = compute_overall_defense_score(
            self.last_cis, self.last_elf, self.last_mounts, self.last_sockets
        )
        self.lbl_host.setText(
            f"Linux {self.last_cis['kernel']} ({self.last_cis['arch']}) • {self.last_cis['hostname']}"
        )
        self.ring_overall.set_score(self.last_overall, "Composite Blue-Team")
        self.ring_cis.set_score(self.last_cis["score"], f"{self.last_cis['passed']}/{self.last_cis['total']} pass")
        self.ring_elf.set_score(self.last_elf.get("avg_score", 0), f"{self.last_elf.get('scanned', 0)} ELF64")
        self.ring_mounts.set_score(self.last_mounts["score"], f"{self.last_mounts['hardened']}/{self.last_mounts['total']} mounts")

        ps = self.last_procs.get("summary", {})
        self.tile_procs.set_value(
            f"{self.last_procs.get('total', 0)} Procs",
            f"{ps.get('non_root', 0)} non-root • {self.last_procs.get('elapsed_ms', 0):.1f} ms C++20 scan",
        )
        self.tile_rwx.set_value(
            f"{ps.get('seccomp_protected', 0)} Seccomp / {ps.get('with_rwx_pages', 0)} RWX",
            f"{ps.get('no_new_privs', 0)} NoNewPrivs • {ps.get('deleted_or_memfd', 0)} fileless",
        )
        self.tile_socks.set_value(
            f"{self.last_sockets.get('total', 0)} Active",
            f"{self.last_sockets.get('wildcard_exposed', 0)} wildcard (0.0.0.0 / ::) exposed",
        )
        self.tile_fim.set_value(
            f"{self.fim_baseline.get('file_count', 0)} Files Sealed",
            f"Root: {self.fim_baseline.get('merkle_root', '')[:16]}...",
        )

        # CIS 20-control summary table
        checks = self.last_cis.get("checks", [])
        self.tbl_cis_summary.setRowCount(len(checks))
        for i, c in enumerate(checks):
            ok = c["passed"]
            self.tbl_cis_summary.setItem(i, 0, _cell(c["cis_id"], "#7dd3fc"))
            self.tbl_cis_summary.setItem(i, 1, _cell(c["category"], "#cbd5e1"))
            self.tbl_cis_summary.setItem(i, 2, _cell(c["key"], "#f8fafc"))
            self.tbl_cis_summary.setItem(i, 3, _cell(c["value"], "#34d399" if ok else "#fbbf24"))
            self.tbl_cis_summary.setItem(i, 4, _cell(c["target"], "#94a3b8"))
            self.tbl_cis_summary.setItem(i, 5, _cell("PASS" if ok else "FAIL", "#34d399" if ok else "#f43f5e", Qt.AlignmentFlag.AlignCenter))

        # Workspace 4: Sockets, Mounts & Persistence
        socks = self.last_sockets.get("sockets", [])
        self.tbl_sockets.setRowCount(len(socks))
        for i, s in enumerate(socks):
            exp_txt = "WILDCARD EXPOSED" if s["wildcard"] else "LOOPBACK / SCOPED"
            exp_col = "#f59e0b" if s["wildcard"] else "#34d399"
            self.tbl_sockets.setItem(i, 0, _cell(s["proto"].upper(), "#7dd3fc"))
            self.tbl_sockets.setItem(i, 1, _cell(s["local_addr"]))
            self.tbl_sockets.setItem(i, 2, _cell(str(s["port"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_sockets.setItem(i, 3, _cell(s["state"], "#cbd5e1"))
            self.tbl_sockets.setItem(i, 4, _cell(str(s["uid"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_sockets.setItem(i, 5, _cell(f"PID {s['pid']} — {s['process']}"))
            self.tbl_sockets.setItem(i, 6, _cell(exp_txt, exp_col))

        mounts = self.last_mounts.get("mounts", [])
        self.tbl_mounts.setRowCount(len(mounts))
        for i, m in enumerate(mounts):
            ok = m["hardened"]
            self.tbl_mounts.setItem(i, 0, _cell(m["mountpoint"], "#f8fafc"))
            self.tbl_mounts.setItem(i, 1, _cell(m["fstype"], "#7dd3fc"))
            self.tbl_mounts.setItem(i, 2, _cell(", ".join(m["missing"]) or "none (fully hardened)", "#fbbf24" if not ok else "#34d399"))
            self.tbl_mounts.setItem(i, 3, _cell("HARDENED" if ok else "NEEDS OPT", "#34d399" if ok else "#f59e0b", Qt.AlignmentFlag.AlignCenter))

        pfind = self.last_persist.get("findings", [])
        self.tbl_persist.setRowCount(len(pfind))
        for i, f in enumerate(pfind):
            st = f["status"]
            col = "#34d399" if st == "CLEAN" else ("#f43f5e" if st == "ALERT" else ("#f59e0b" if st == "WARN" else "#7dd3fc"))
            self.tbl_persist.setItem(i, 0, _cell(f["surface"], "#f8fafc"))
            self.tbl_persist.setItem(i, 1, _cell(st, col, Qt.AlignmentFlag.AlignCenter))
            self.tbl_persist.setItem(i, 2, _cell(f["detail"]))

    def action_scan_processes(self) -> None:
        self.last_procs = self.core.inspect_processes(max_procs=512)
        ps = self.last_procs.get("summary", {})
        self.lbl_proc_banner.setText(
            f"Inspected {self.last_procs['total']} userland Linux processes in {self.last_procs['elapsed_ms']:.2f} ms (C++20 /proc walk)  |  "
            f"Seccomp={ps.get('seccomp_protected', 0)}  NoNewPrivs={ps.get('no_new_privs', 0)}  "
            f"With RWX={ps.get('with_rwx_pages', 0)}  Deleted/Memfd={ps.get('deleted_or_memfd', 0)}"
        )
        self._render_proc_table()

    def _render_proc_table(self) -> None:
        q = self.txt_proc_filter.text().strip().lower()
        rwx_only = self.chk_rwx_only.isChecked()
        elev_only = self.chk_elevated_only.isChecked()
        rows = []
        for p in self.last_procs.get("processes", []):
            if rwx_only and p["rwx_regions"] == 0:
                continue
            if elev_only and p["risk_score"] < 20:
                continue
            if q and q not in p["name"].lower() and q not in p["exe"].lower() and q != str(p["pid"]):
                continue
            rows.append(p)

        self.tbl_procs.setRowCount(len(rows))
        for i, p in enumerate(rows):
            sc_map = {0: "OFF", 1: "STRICT", 2: "FILTER"}
            sc_txt = sc_map.get(p["seccomp"], str(p["seccomp"]))
            r_col = "#f43f5e" if p["risk_level"] in ("CRITICAL", "HIGH") else ("#f59e0b" if p["risk_level"] == "ELEVATED" else "#34d399")
            self.tbl_procs.setItem(i, 0, _cell(str(p["pid"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_procs.setItem(i, 1, _cell(str(p["ppid"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_procs.setItem(i, 2, _cell(str(p["uid"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_procs.setItem(i, 3, _cell(p["name"], "#f8fafc"))
            self.tbl_procs.setItem(i, 4, _cell(sc_txt, "#34d399" if p["seccomp"] > 0 else "#94a3b8", Qt.AlignmentFlag.AlignCenter))
            self.tbl_procs.setItem(i, 5, _cell("YES" if p["no_new_privs"] else "NO", "#34d399" if p["no_new_privs"] else "#94a3b8", Qt.AlignmentFlag.AlignCenter))
            self.tbl_procs.setItem(i, 6, _cell(str(p["rwx_regions"]), "#f43f5e" if p["rwx_regions"] > 0 else "#34d399", Qt.AlignmentFlag.AlignCenter))
            self.tbl_procs.setItem(i, 7, _cell(p["cap_eff"], "#fbbf24" if p["cap_eff"] != "0x0" else "#64748b"))
            self.tbl_procs.setItem(i, 8, _cell(f"{p['risk_score']} {p['risk_level']}", r_col))
            self.tbl_procs.setItem(i, 9, _cell(p["exe"] or "(unreadable by non-root)"))

    def action_browse_elf_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Select Directory of ELF64 Binaries", self.txt_elf_dir.text())
        if chosen:
            self.txt_elf_dir.setText(chosen)
            self.action_scan_elf()

    def action_audit_self_so(self) -> None:
        self.txt_elf_dir.setText(str(self.core.lib_path))
        self.action_scan_elf()

    def action_scan_elf(self) -> None:
        target = self.txt_elf_dir.text().strip() or "/usr/bin"
        self.last_elf = self.core.audit_elf_dir(target, max_files=120)
        self.elf_bar_widget.set_elf_report(self.last_elf)
        c = self.last_elf.get("controls", {})
        self.lbl_elf_banner.setText(
            f"Audited {self.last_elf['scanned']} ELF64 binaries in {self.last_elf['elapsed_ms']:.2f} ms  |  "
            f"Avg Score: {self.last_elf['avg_score']:.1f}/100  |  "
            f"PIE={c.get('pie', 0)}  NX={c.get('nx_stack', 0)}  Full-RELRO={c.get('full_relro', 0)}  "
            f"Canary={c.get('canary', 0)}  FORTIFY={c.get('fortify', 0)}  CET={c.get('cet', 0)}"
        )

        bins = self.last_elf.get("binaries", [])
        self.tbl_elf.setRowCount(len(bins))
        for i, b in enumerate(bins):
            gcol = "#34d399" if b["grade"] in ("A+", "A") else ("#fbbf24" if b["grade"] in ("B", "C") else "#f43f5e")
            self.tbl_elf.setItem(i, 0, _cell(b["name"], "#f8fafc"))
            self.tbl_elf.setItem(i, 1, _cell("YES" if b["pie"] else "NO", "#34d399" if b["pie"] else "#f43f5e", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 2, _cell("YES" if b["nx"] else "NO", "#34d399" if b["nx"] else "#f43f5e", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 3, _cell(b["relro"], "#34d399" if b["relro"] == "Full" else "#fbbf24", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 4, _cell("YES" if b["canary"] else "NO", "#34d399" if b["canary"] else "#fbbf24", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 5, _cell("YES" if b["fortify"] else "NO", "#34d399" if b["fortify"] else "#94a3b8", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 6, _cell("YES" if b["zero_rwx"] else "RWX!", "#34d399" if b["zero_rwx"] else "#f43f5e", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 7, _cell("IBT" if b["cet_ibt"] else "—", "#34d399" if b["cet_ibt"] else "#64748b", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 8, _cell("SHSTK" if b["cet_shstk"] else "—", "#34d399" if b["cet_shstk"] else "#64748b", Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 9, _cell(str(b["score"]), gcol, Qt.AlignmentFlag.AlignCenter))
            self.tbl_elf.setItem(i, 10, _cell(b["grade"], gcol, Qt.AlignmentFlag.AlignCenter))

    def action_capture_fim_baseline(self) -> None:
        d = self.txt_fim_dir.text().strip() or "/etc/ssh"
        self.fim_baseline = self.core.snapshot_fim(d, max_files=200)
        self.fim_current = self.fim_baseline
        self._render_fim_view(diff_fim_snapshots(self.fim_baseline, self.fim_current))

    def action_verify_fim(self) -> None:
        d = self.txt_fim_dir.text().strip() or "/etc/ssh"
        self.fim_current = self.core.snapshot_fim(d, max_files=200)
        b_dir = self.fim_baseline.get("directory")
        c_dir = self.fim_current.get("directory")
        if b_dir and c_dir and b_dir != c_dir:
            self.status_bar.showMessage(
                f"FIM baseline directory mismatch: baseline={b_dir} vs current={c_dir} (recapture baseline if directory changed)"
            )
        self._render_fim_view(diff_fim_snapshots(self.fim_baseline, self.fim_current))

    def action_jump_fim_sandbox(self) -> None:
        self.switch_workspace(4)
        self.action_run_fim_sandbox_demo()

    def action_run_fim_sandbox_demo(self) -> None:
        demo = self.core.run_isolated_fim_tamper_demo()
        self.fim_baseline = demo["baseline"]
        self.fim_current = demo["current"]
        self._render_fim_view(demo["diff"])

    def _render_fim_view(self, diff: dict[str, Any]) -> None:
        intact = diff["integrity_intact"]
        if intact:
            self.lbl_fim_verdict.setStyleSheet(
                "background:rgba(16,185,129,0.14);border:1px solid #10b981;border-radius:8px;padding:10px 14px;"
                "font-family:'DejaVu Sans Mono',monospace;font-size:12px;font-weight:700;color:#34d399;"
            )
            self.lbl_fim_verdict.setText(
                f"INTEGRITY VERIFIED (0 DRIFT) — {self.fim_current.get('file_count', 0)} files | "
                f"RFC 6962 Merkle Root: {diff['current_root']}"
            )
        else:
            self.lbl_fim_verdict.setStyleSheet(
                "background:rgba(244,63,94,0.16);border:1px solid #f43f5e;border-radius:8px;padding:10px 14px;"
                "font-family:'DejaVu Sans Mono',monospace;font-size:12px;font-weight:700;color:#fda4af;"
            )
            self.lbl_fim_verdict.setText(
                f"INTEGRITY DRIFT DETECTED ({diff['change_count']} EVENTS) | "
                f"Baseline Root: {diff['baseline_root'][:20]}... != Current Root: {diff['current_root'][:20]}..."
            )

        changes = diff.get("changes", [])
        self.tbl_fim_diff.setRowCount(len(changes))
        for i, ch in enumerate(changes):
            st = ch["status"]
            col = "#f43f5e" if st in ("CONTENT_MODIFIED", "DELETED") else "#fbbf24"
            self.tbl_fim_diff.setItem(i, 0, _cell(ch["path"], "#f8fafc"))
            self.tbl_fim_diff.setItem(i, 1, _cell(st, col))
            self.tbl_fim_diff.setItem(i, 2, _cell(ch["before"], "#94a3b8"))
            self.tbl_fim_diff.setItem(i, 3, _cell(ch["after"], "#fda4af"))

        files = self.fim_current.get("files", [])
        self.tbl_fim_files.setRowCount(len(files))
        for i, f in enumerate(files):
            self.tbl_fim_files.setItem(i, 0, _cell(f["path"], "#f8fafc"))
            self.tbl_fim_files.setItem(i, 1, _cell(f["mode"], "#7dd3fc", Qt.AlignmentFlag.AlignCenter))
            self.tbl_fim_files.setItem(i, 2, _cell(str(f["size"]), align=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter))
            self.tbl_fim_files.setItem(i, 3, _cell(f["sha256"], "#34d399"))

    def _current_blueprint_text(self) -> tuple[str, str]:
        kind = self.cmb_bp.currentData()
        if kind == "systemd":
            return generate_systemd_sandbox_dropin(), "10-sentinel-sandbox.conf"
        if kind == "sarif":
            return export_sarif_2_1_0(self.last_cis, self.last_elf, self.last_mounts, self.last_sockets), "sentinel_findings.sarif.json"
        if kind == "markdown":
            return (
                export_executive_markdown(
                    self.last_overall, self.last_cis, self.last_elf,
                    self.last_procs, self.last_mounts, self.last_sockets, self.fim_baseline,
                ),
                "sentinel_blue_team_report.md",
            )
        return generate_sysctl_dropin(self.last_cis), "99-sentinel-hardening.conf"

    def action_refresh_blueprint(self) -> None:
        text, _ = self._current_blueprint_text()
        self.txt_bp.setPlainText(text)

    def action_save_blueprint(self) -> None:
        text, default_name = self._current_blueprint_text()
        path, _ = QFileDialog.getSaveFileName(self, "Save Hardening Blueprint", default_name)
        if path:
            try:
                atomic_write_text(Path(path), text)
            except OSError as exc:
                self.status_bar.showMessage(f"Failed to export {default_name} -> {path}: {exc}")
            else:
                self.status_bar.showMessage(f"Exported {default_name} ({len(text):,} B) -> {path}")
