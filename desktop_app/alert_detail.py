"""
Alert detail panel: full investigation report for a selected alert.
Shows file hash, process info, ML model breakdown, and recommended actions.
"""

from __future__ import annotations

import json
from typing import Dict

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QGroupBox, QTextEdit, QProgressBar, QFrame, QScrollArea,
)


class AlertDetailWidget(QWidget):
    """Full investigation report for one alert."""

    action_requested = pyqtSignal(str, dict)  # (action_type, alert_dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._current_alert: Dict = {}
        self._setup_ui()

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)

        # Header
        header = QHBoxLayout()
        self._title_label = QLabel("Select an alert to investigate")
        self._title_label.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        self._severity_badge = QLabel("")
        self._severity_badge.setFixedWidth(100)
        self._severity_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._severity_badge.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))

        header.addWidget(self._title_label)
        header.addStretch()
        header.addWidget(self._severity_badge)
        root.addLayout(header)

        # Scroll area for content
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setSpacing(10)

        # ── ML Scores ───────────────────────────────────
        scores_group = QGroupBox("Detection Scores")
        scores_layout = QVBoxLayout(scores_group)

        self._score_bars = {}
        for name in ["Ensemble Score", "RF Score", "QSVM Score"]:
            row = QHBoxLayout()
            lbl = QLabel(name)
            lbl.setFixedWidth(120)
            bar = QProgressBar()
            bar.setRange(0, 1000)
            bar.setFixedHeight(14)
            val_lbl = QLabel("0.000")
            val_lbl.setFixedWidth(50)
            val_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            row.addWidget(lbl)
            row.addWidget(bar)
            row.addWidget(val_lbl)
            scores_layout.addLayout(row)
            self._score_bars[name] = (bar, val_lbl)

        content_layout.addWidget(scores_group)

        # ── Process Info ─────────────────────────────────
        proc_group = QGroupBox("Process Information")
        proc_layout = QVBoxLayout(proc_group)
        self._proc_info = QTextEdit()
        self._proc_info.setReadOnly(True)
        self._proc_info.setFixedHeight(130)
        proc_layout.addWidget(self._proc_info)
        content_layout.addWidget(proc_group)

        # ── File Hashes ──────────────────────────────────
        hash_group = QGroupBox("File Hashes")
        hash_layout = QVBoxLayout(hash_group)
        self._hash_info = QTextEdit()
        self._hash_info.setReadOnly(True)
        self._hash_info.setFixedHeight(80)
        hash_layout.addWidget(self._hash_info)
        content_layout.addWidget(hash_group)

        # ── Raw Event ────────────────────────────────────
        raw_group = QGroupBox("Raw Event Data")
        raw_layout = QVBoxLayout(raw_group)
        self._raw_json = QTextEdit()
        self._raw_json.setReadOnly(True)
        self._raw_json.setFixedHeight(200)
        raw_layout.addWidget(self._raw_json)
        content_layout.addWidget(raw_group)

        # ── Recommended Actions ──────────────────────────
        rec_group = QGroupBox("Recommended Actions")
        rec_layout = QVBoxLayout(rec_group)
        self._recommendations = QLabel("No alert selected.")
        self._recommendations.setWordWrap(True)
        self._recommendations.setStyleSheet("color: #4fc3f7;")
        rec_layout.addWidget(self._recommendations)
        content_layout.addWidget(rec_group)

        content_layout.addStretch()
        scroll.setWidget(content)
        root.addWidget(scroll, stretch=1)

        # ── Action Buttons ───────────────────────────────
        actions_row = QHBoxLayout()
        self._btn_kill = QPushButton("Kill Process")
        self._btn_kill.setObjectName("btn_kill")
        self._btn_quarantine = QPushButton("Quarantine File")
        self._btn_quarantine.setObjectName("btn_quarantine")
        self._btn_block = QPushButton("Block IP")
        self._btn_approve = QPushButton("Mark Safe")
        self._btn_approve.setObjectName("btn_approve")

        for btn in [self._btn_kill, self._btn_quarantine, self._btn_block, self._btn_approve]:
            btn.setEnabled(False)
            actions_row.addWidget(btn)

        root.addLayout(actions_row)

        # Connections
        self._btn_kill.clicked.connect(lambda: self._emit_action("kill"))
        self._btn_quarantine.clicked.connect(lambda: self._emit_action("quarantine"))
        self._btn_block.clicked.connect(lambda: self._emit_action("block_ip"))
        self._btn_approve.clicked.connect(lambda: self._emit_action("mark_safe"))

    def show_alert(self, alert: Dict):
        """Populate all fields with alert data."""
        self._current_alert = alert
        sev = alert.get("severity", "LOW")
        colors = {"HIGH": "#f44336", "MEDIUM": "#ff9800", "LOW": "#4caf50"}

        self._title_label.setText(alert.get("title", "Unknown Event"))
        self._severity_badge.setText(f"  {sev}  ")
        self._severity_badge.setStyleSheet(
            f"background: {colors.get(sev, '#888')}; color: white; border-radius: 4px; padding: 4px;"
        )

        # Score bars
        scores = {
            "Ensemble Score": alert.get("score", 0.0),
            "RF Score": alert.get("rf_score", 0.0),
            "QSVM Score": alert.get("qsvm_score", 0.0),
        }
        for name, score in scores.items():
            bar, val_lbl = self._score_bars[name]
            bar.setValue(int(score * 1000))
            val_lbl.setText(f"{score:.3f}")
            color = "#f44336" if score >= 0.8 else "#ff9800" if score >= 0.5 else "#4caf50"
            bar.setStyleSheet(f"QProgressBar::chunk {{ background: {color}; border-radius: 5px; }}")

        # Process info
        proc = alert.get("process_info", alert)
        proc_text = "\n".join([
            f"Image    : {proc.get('process_image', proc.get('image', 'N/A'))}",
            f"PID      : {proc.get('process_id', proc.get('pid', 'N/A'))}",
            f"Parent   : {proc.get('parent_image', 'N/A')}",
            f"User     : {proc.get('user', 'N/A')}",
            f"CMD      : {proc.get('command_line', 'N/A')[:120]}",
            f"IntLevel : {proc.get('integrity_level', 'N/A')}",
        ])
        self._proc_info.setPlainText(proc_text)

        # File hashes
        hashes = alert.get("hashes", {})
        hash_text = "\n".join([
            f"MD5    : {hashes.get('md5', 'N/A')}",
            f"SHA256 : {hashes.get('sha256', 'N/A')}",
        ])
        self._hash_info.setPlainText(hash_text)

        # Raw JSON
        self._raw_json.setPlainText(json.dumps(alert, indent=2, default=str))

        # Recommendations
        rec = self._generate_recommendations(sev, alert.get("score", 0.0))
        self._recommendations.setText(rec)

        # Enable buttons
        for btn in [self._btn_kill, self._btn_quarantine, self._btn_block, self._btn_approve]:
            btn.setEnabled(True)

    def _generate_recommendations(self, severity: str, score: float) -> str:
        if severity == "HIGH":
            return (
                "⚠ IMMEDIATE ACTION REQUIRED\n"
                "• Process has been automatically terminated\n"
                "• File has been moved to quarantine\n"
                "• Network communication blocked\n"
                "• Review process tree for lateral spread\n"
                "• Check registry persistence keys"
            )
        elif severity == "MEDIUM":
            return (
                "⚡ REVIEW REQUIRED\n"
                "• File has been quarantined pending review\n"
                "• Verify if process is legitimate\n"
                "• Check parent process for compromise\n"
                "• Consider blocking source IP if external\n"
                "• Use 'Mark Safe' to restore if false positive"
            )
        return (
            "✓ Low risk — monitoring\n"
            "• Continue monitoring this endpoint\n"
            "• No immediate action required"
        )

    def _emit_action(self, action: str):
        if self._current_alert:
            self.action_requested.emit(action, self._current_alert)
