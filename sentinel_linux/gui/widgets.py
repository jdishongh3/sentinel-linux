"""Custom HiDPI QPainter Vector Visualizations for Sentinel-Linux (Zero Plotting Dependencies)."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QPainter, QPen
from PyQt6.QtWidgets import QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget


class StatTile(QFrame):
    def __init__(self, title: str, value: str = "—", subtitle: str = "", accent: str = "#10b981") -> None:
        super().__init__()
        self.setStyleSheet(
            f"QFrame {{ background-color: #0b1220; border: 1px solid #1b2b46; "
            f"border-left: 3px solid {accent}; border-radius: 10px; }}"
        )
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(3)

        self._t = QLabel(title.upper())
        self._t.setStyleSheet("color:#94a3b8;font-size:10px;font-weight:700;letter-spacing:0.8px;border:none;")
        self._v = QLabel(value)
        self._v.setStyleSheet(
            f"color:{accent};font-family:'JetBrains Mono','DejaVu Sans Mono',monospace;"
            "font-size:19px;font-weight:800;border:none;"
        )
        self._s = QLabel(subtitle)
        self._s.setStyleSheet("color:#64748b;font-size:11px;border:none;")
        self._s.setWordWrap(True)

        lay.addWidget(self._t)
        lay.addWidget(self._v)
        lay.addWidget(self._s)

    def set_value(self, value: str, subtitle: str | None = None) -> None:
        self._v.setText(value)
        if subtitle is not None:
            self._s.setText(subtitle)


class DefenseScoreRingWidget(QWidget):
    """Circular QPainter score gauge ring for CIS, ELF Fleet, Mounts & Overall Defense."""

    def __init__(self, label: str, accent: str = "#10b981", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._label = label
        self._score = 0.0
        self._sub = ""
        self._accent = QColor(accent)
        self.setMinimumSize(156, 150)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_score(self, score: float, sub: str = "") -> None:
        self._score = max(0.0, min(100.0, float(score)))
        self._sub = sub
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        p.setPen(QPen(QColor("#1b2b46"), 1))
        p.setBrush(QColor("#0b1220"))
        p.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 12, 12)

        size = max(16.0, float(min(w - 36, h - 54)))
        cx, cy = w / 2.0, 15.0 + size / 2.0
        rect = QRectF(cx - size / 2.0, cy - size / 2.0, size, size)

        p.setPen(QPen(QColor("#182740"), 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 210 * 16, -240 * 16)

        col = self._accent
        if self._score < 45:
            col = QColor("#f43f5e")
        elif self._score < 75:
            col = QColor("#f59e0b")
        p.setPen(QPen(col, 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 210 * 16, int(round(-240.0 * (self._score / 100.0) * 16.0)))

        p.setPen(QColor("#f8fafc"))
        p.setFont(QFont("DejaVu Sans Mono", 17, QFont.Weight.Bold))
        p.drawText(QRectF(0, cy - 16, w, 28), Qt.AlignmentFlag.AlignCenter, f"{self._score:.0f}%")

        p.setPen(QColor("#cbd5e1"))
        p.setFont(QFont("DejaVu Sans", 9, QFont.Weight.Bold))
        p.drawText(QRectF(6, h - 37, w - 12, 18), Qt.AlignmentFlag.AlignCenter, self._label)

        p.setPen(QColor("#64748b"))
        p.setFont(QFont("DejaVu Sans Mono", 8))
        p.drawText(QRectF(6, h - 20, w - 12, 16), Qt.AlignmentFlag.AlignCenter, self._sub)


class ElfHardeningBarWidget(QWidget):
    """8-Control ELF64 Fleet Exploit-Mitigation Coverage Bar Matrix (QPainter)."""

    CONTROLS = (
        ("pie", "PIE (ASLR)"),
        ("nx_stack", "NX Stack"),
        ("full_relro", "Full RELRO"),
        ("canary", "Stack Canary"),
        ("fortify", "FORTIFY_SOURCE"),
        ("zero_rwx", "0 RWX Segments"),
        ("cet", "Intel CET IBT/SHSTK"),
        ("safe_rpath", "Safe RPATH"),
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._data: dict[str, Any] = {}
        self.setMinimumHeight(210)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_elf_report(self, report: dict[str, Any]) -> None:
        self._data = report
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        p.setPen(QPen(QColor("#1b2b46"), 1))
        p.setBrush(QColor("#0b1220"))
        p.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 12, 12)

        total = max(1, int(self._data.get("scanned", 0)))
        directory = self._data.get("directory", "/usr/bin")
        elapsed = self._data.get("elapsed_ms", 0.0)
        controls = self._data.get("controls", {})

        p.setPen(QColor("#f8fafc"))
        p.setFont(QFont("DejaVu Sans", 10, QFont.Weight.Bold))
        p.drawText(
            QRectF(16, 10, w - 32, 20),
            Qt.AlignmentFlag.AlignLeft,
            f"NATIVE C++20 ELF64 FLEET HARDENING COVERAGE — {directory} ({self._data.get('scanned', 0)} BINARIES IN {elapsed:.1f} ms)",
        )

        # 2 columns x 4 rows of crisp horizontal bars
        col_gap = 28.0
        col_w = (w - 32.0 - col_gap) / 2.0
        row_h = (h - 48.0) / 4.0

        for idx, (key, label) in enumerate(self.CONTROLS):
            col = idx // 4
            row = idx % 4
            x0 = 16.0 + col * (col_w + col_gap)
            y0 = 40.0 + row * row_h

            val = int(controls.get(key, 0))
            pct = (val * 100.0) / total if self._data.get("scanned", 0) > 0 else 0.0
            bar_col = QColor("#10b981") if pct >= 90 else (QColor("#f59e0b") if pct >= 60 else QColor("#f43f5e"))

            p.setPen(QColor("#cbd5e1"))
            p.setFont(QFont("DejaVu Sans Mono", 9, QFont.Weight.Bold))
            p.drawText(QRectF(x0, y0, 155, 18), Qt.AlignmentFlag.AlignLeft, label)

            p.setPen(bar_col)
            p.drawText(QRectF(x0, y0, col_w, 18), Qt.AlignmentFlag.AlignRight, f"{val}/{self._data.get('scanned', 0)} ({pct:.0f}%)")

            bar_y = y0 + 21.0
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#152238"))
            p.drawRoundedRect(QRectF(x0, bar_y, col_w, 10), 4, 4)

            fill_w = max(4.0, col_w * (pct / 100.0)) if val > 0 else 0.0
            if fill_w > 0:
                p.setBrush(bar_col)
                p.drawRoundedRect(QRectF(x0, bar_y, fill_w, 10), 4, 4)
