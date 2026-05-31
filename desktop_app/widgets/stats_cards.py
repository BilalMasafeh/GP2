"""
KPI statistic cards for the main dashboard header.
Each card shows a large metric with label, icon, and trend.
"""
from __future__ import annotations
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel


class StatsCard(QFrame):
    """
    A single KPI card:
    ┌─────────────────────┐
    │  icon   LABEL       │
    │       1,247         │
    │       ↑ +12         │
    └─────────────────────┘
    """

    def __init__(
        self,
        label: str,
        icon: str = "",
        accent_color: str = "#3b82f6",
        parent=None,
    ):
        super().__init__(parent)
        self._accent = accent_color
        self.setObjectName("StatsCard")
        self.setMinimumWidth(130)
        self.setMinimumHeight(90)
        self._setup_ui(label, icon)

    def _setup_ui(self, label: str, icon: str):
        self.setStyleSheet(f"""
            QFrame#StatsCard {{
                background: #111827;
                border: 1px solid #1e293b;
                border-radius: 12px;
                padding: 4px;
            }}
            QFrame#StatsCard:hover {{
                border-color: {self._accent}80;
            }}
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 10)
        layout.setSpacing(2)

        # Top row: icon + label
        top = QHBoxLayout()
        top.setSpacing(6)
        if icon:
            icon_lbl = QLabel(icon)
            icon_lbl.setFont(QFont("Segoe UI", 14))
            top.addWidget(icon_lbl)
        name_lbl = QLabel(label)
        name_lbl.setStyleSheet("color: #64748b; font-size: 11px; font-weight: 600; letter-spacing: 0.5px;")
        top.addWidget(name_lbl)
        top.addStretch()
        layout.addLayout(top)

        # Value
        self._value_lbl = QLabel("0")
        self._value_lbl.setFont(QFont("Segoe UI", 26, QFont.Weight.Bold))
        self._value_lbl.setStyleSheet(f"color: {self._accent};")
        self._value_lbl.setAlignment(Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(self._value_lbl)

        # Trend/sub-label
        self._trend_lbl = QLabel("")
        self._trend_lbl.setStyleSheet("color: #475569; font-size: 10px;")
        layout.addWidget(self._trend_lbl)

    def set_value(self, value: int, trend: str = ""):
        self._value_lbl.setText(f"{value:,}")
        if trend:
            self._trend_lbl.setText(trend)

    def set_trend(self, text: str, positive: bool = True):
        color = "#10b981" if positive else "#ef4444"
        arrow = "↑" if positive else "↓"
        self._trend_lbl.setText(f"<span style='color:{color}'>{arrow} {text}</span>")
        self._trend_lbl.setTextFormat(Qt.TextFormat.RichText)


class QuantumStatusCard(QFrame):
    """Shows quantum/classical mode status with animated indicator."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("QuantumStatusCard")
        self.setMinimumWidth(200)
        self.setMinimumHeight(90)
        self._quantum_active = False
        self._setup_ui()

    def _setup_ui(self):
        self.setStyleSheet("""
            QFrame#QuantumStatusCard {
                background: #111827;
                border: 1px solid #1e293b;
                border-radius: 12px;
                padding: 4px;
            }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 10)
        layout.setSpacing(4)

        top = QHBoxLayout()
        lbl = QLabel("QUANTUM STATUS")
        lbl.setStyleSheet("color: #64748b; font-size: 11px; font-weight: 600; letter-spacing: 0.5px;")
        top.addWidget(lbl)
        top.addStretch()
        layout.addLayout(top)

        self._status_lbl = QLabel("⬡  Classical Mode")
        self._status_lbl.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        self._status_lbl.setStyleSheet("color: #60a5fa;")
        layout.addWidget(self._status_lbl)

        weights_row = QHBoxLayout()
        self._rf_lbl = QLabel("RF 1.0")
        self._rf_lbl.setStyleSheet("color: #475569; font-size: 10px;")
        self._qsvm_lbl = QLabel("QSVM 0.0")
        self._qsvm_lbl.setStyleSheet("color: #475569; font-size: 10px;")
        weights_row.addWidget(self._rf_lbl)
        weights_row.addStretch()
        weights_row.addWidget(self._qsvm_lbl)
        layout.addLayout(weights_row)

    def set_quantum_active(self, active: bool, rf_w: float = 0.6, qsvm_w: float = 0.4):
        self._quantum_active = active
        if active:
            self._status_lbl.setText("⚡  Quantum Active")
            self._status_lbl.setStyleSheet("color: #10b981;")
            self.setStyleSheet("""
                QFrame#QuantumStatusCard {
                    background: #111827;
                    border: 1px solid #10b98140;
                    border-radius: 12px;
                    padding: 4px;
                }
            """)
        else:
            self._status_lbl.setText("⬡  Classical Mode")
            self._status_lbl.setStyleSheet("color: #60a5fa;")
            self.setStyleSheet("""
                QFrame#QuantumStatusCard {
                    background: #111827;
                    border: 1px solid #1e293b;
                    border-radius: 12px;
                    padding: 4px;
                }
            """)
        self._rf_lbl.setText(f"RF {rf_w:.1f}")
        self._qsvm_lbl.setText(f"QSVM {qsvm_w:.1f}")
