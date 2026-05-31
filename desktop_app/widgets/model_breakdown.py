"""
Model breakdown panel: shows RF score, QSVM score, and ensemble score
as animated progress bars with numeric values.
"""
from __future__ import annotations
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QProgressBar, QFrame,
)


class ScoreBar(QWidget):
    """One labeled progress bar for a single model score."""

    def __init__(self, label: str, color: str, parent=None):
        super().__init__(parent)
        self._color = color
        self._target = 0.0
        self._current = 0.0
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(8)

        self._lbl = QLabel(label)
        self._lbl.setFixedWidth(50)
        self._lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")

        self._bar = QProgressBar()
        self._bar.setRange(0, 1000)
        self._bar.setValue(0)
        self._bar.setTextVisible(False)
        self._bar.setFixedHeight(10)
        self._bar.setStyleSheet(f"""
            QProgressBar {{
                background: #1e293b;
                border-radius: 5px;
                border: none;
            }}
            QProgressBar::chunk {{
                background: {color};
                border-radius: 5px;
            }}
        """)

        self._val_lbl = QLabel("0.000")
        self._val_lbl.setFixedWidth(42)
        self._val_lbl.setStyleSheet(f"color: {color}; font-size: 12px; font-weight: 600;")
        self._val_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        layout.addWidget(self._lbl)
        layout.addWidget(self._bar, stretch=1)
        layout.addWidget(self._val_lbl)

        self._timer = QTimer()
        self._timer.setInterval(16)
        self._timer.timeout.connect(self._step)

    def set_score(self, score: float):
        self._target = max(0.0, min(1.0, score))
        if not self._timer.isActive():
            self._timer.start()

    def _step(self):
        diff = self._target - self._current
        if abs(diff) < 0.002:
            self._current = self._target
            self._timer.stop()
        else:
            self._current += diff * 0.15
        self._bar.setValue(int(self._current * 1000))
        self._val_lbl.setText(f"{self._current:.3f}")


class ModelBreakdownWidget(QFrame):
    """
    Shows RF score, QSVM score, and final ensemble score as animated bars.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("ModelBreakdown")
        self.setStyleSheet("""
            QFrame#ModelBreakdown {
                background: #111827;
                border: 1px solid #1e293b;
                border-radius: 12px;
                padding: 4px;
            }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        title = QLabel("MODEL BREAKDOWN")
        title.setStyleSheet("color: #64748b; font-size: 11px; font-weight: 600; letter-spacing: 0.5px;")
        layout.addWidget(title)

        self._rf_bar = ScoreBar("RF", "#3b82f6")
        self._qsvm_bar = ScoreBar("QSVM", "#8b5cf6")
        self._final_bar = ScoreBar("FINAL", "#ef4444")

        layout.addWidget(self._rf_bar)
        layout.addWidget(self._qsvm_bar)

        # Separator
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet("border: none; border-top: 1px solid #1e293b;")
        sep.setFixedHeight(1)
        layout.addWidget(sep)

        layout.addWidget(self._final_bar)

        # Decision label
        self._decision_lbl = QLabel("Awaiting data…")
        self._decision_lbl.setStyleSheet("color: #64748b; font-size: 11px;")
        self._decision_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self._decision_lbl)

    def update_scores(self, rf: float, qsvm: float, final: float, severity: str = ""):
        self._rf_bar.set_score(rf)
        self._qsvm_bar.set_score(qsvm)
        self._final_bar.set_score(final)

        color_map = {"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#10b981"}
        color = color_map.get(severity, "#64748b")
        if severity:
            self._decision_lbl.setText(
                f"<span style='color:{color};font-weight:bold;'>▶ {severity}</span>"
                f"  ensemble = {final:.3f}"
            )
            self._decision_lbl.setTextFormat(Qt.TextFormat.RichText)
