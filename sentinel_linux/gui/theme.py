"""Emerald & Steel Blue-Team SOC QSS Stylesheet for Sentinel-Linux (PyQt6)."""

BLUE_TEAM_QSS = """
QMainWindow, QWidget {
    background-color: #060a12;
    color: #e2e8f0;
    font-family: "Inter", "DejaVu Sans", "Liberation Sans", sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background-color: #09101d;
    border-right: 1px solid #1b2a42;
}

QLabel#BrandTitle {
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 17px;
    font-weight: 800;
    color: #f8fafc;
    letter-spacing: 0.9px;
}

QLabel#BrandSub {
    font-size: 11px;
    color: #64748b;
}

QLabel#CoreBadge {
    background-color: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(16, 185, 129, 0.50);
    border-radius: 6px;
    color: #34d399;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 10px;
    font-weight: 700;
    padding: 6px 8px;
}

QPushButton.navBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    color: #94a3b8;
    text-align: left;
    padding: 10px 12px;
    font-size: 13px;
    font-weight: 600;
}

QPushButton.navBtn:hover {
    background-color: #101b2e;
    color: #f1f5f9;
}

QPushButton.navBtn[active="true"] {
    background-color: #0f242c;
    border: 1px solid #10b981;
    color: #ffffff;
}

QPushButton.primaryBtn {
    background-color: #059669;
    border: 1px solid #10b981;
    border-radius: 7px;
    color: #ffffff;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.primaryBtn:hover {
    background-color: #047857;
}

QPushButton.infoBtn {
    background-color: #0284c7;
    border: 1px solid #38bdf8;
    border-radius: 7px;
    color: #ffffff;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.infoBtn:hover {
    background-color: #0369a1;
}

QPushButton.warnBtn {
    background-color: rgba(245, 158, 11, 0.16);
    border: 1px solid #f59e0b;
    border-radius: 7px;
    color: #fde68a;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.warnBtn:hover {
    background-color: rgba(245, 158, 11, 0.28);
}

QPushButton.ghostBtn {
    background-color: #0f1829;
    border: 1px solid #243554;
    border-radius: 7px;
    color: #cbd5e1;
    font-weight: 600;
    padding: 7px 12px;
}

QPushButton.ghostBtn:hover {
    border-color: #10b981;
    color: #ffffff;
}

QFrame.card {
    background-color: #0b1220;
    border: 1px solid #1b2b46;
    border-radius: 12px;
}

QLabel.sectionTitle {
    font-size: 16px;
    font-weight: 700;
    color: #f8fafc;
}

QTableWidget {
    background-color: #080e1a;
    alternate-background-color: #0c1425;
    border: 1px solid #1b2b46;
    border-radius: 8px;
    gridline-color: #16233a;
    color: #e2e8f0;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
    selection-background-color: rgba(16, 185, 129, 0.22);
}

QHeaderView::section {
    background-color: #101a2e;
    color: #94a3b8;
    border: none;
    border-bottom: 1px solid #1b2b46;
    padding: 6px 8px;
    font-weight: 700;
    font-size: 11px;
}

QPlainTextEdit, QLineEdit, QComboBox {
    background-color: #070c16;
    border: 1px solid #223452;
    border-radius: 7px;
    color: #e2e8f0;
    padding: 6px 8px;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
}

QCheckBox {
    color: #cbd5e1;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
    spacing: 6px;
}

QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid #355078;
    background-color: #0a1220;
}

QCheckBox::indicator:checked {
    background-color: #10b981;
    border-color: #34d399;
}

QStatusBar {
    background-color: #080d18;
    border-top: 1px solid #1b2a42;
    color: #94a3b8;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
}
"""
