"""
Settings panel: configure detection thresholds, quantum mode, notifications.
Changes are saved to config/edr-settings.yaml and applied immediately.
"""

from __future__ import annotations

from pathlib import Path
import yaml

from PyQt6.QtCore import pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QGroupBox, QDoubleSpinBox, QSpinBox, QCheckBox, QComboBox, QLineEdit,
    QFormLayout, QScrollArea, QMessageBox,
)

SETTINGS_PATH = Path(__file__).parent.parent / "config" / "edr-settings.yaml"


class SettingsPanel(QWidget):
    """Live-reloadable settings panel."""

    settings_changed = pyqtSignal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._settings: dict = {}
        self._load_settings()
        self._setup_ui()

    def _load_settings(self):
        try:
            with open(SETTINGS_PATH) as f:
                self._settings = yaml.safe_load(f) or {}
        except Exception:
            self._settings = {}

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setSpacing(12)

        # ── Detection Thresholds ─────────────────────────
        detection_group = QGroupBox("Detection Thresholds")
        form = QFormLayout(detection_group)

        d = self._settings.get("detection", {})

        self._high_thresh = QDoubleSpinBox()
        self._high_thresh.setRange(0.5, 1.0)
        self._high_thresh.setSingleStep(0.05)
        self._high_thresh.setValue(d.get("high_threshold", 0.80))
        form.addRow("HIGH threshold:", self._high_thresh)

        self._med_thresh = QDoubleSpinBox()
        self._med_thresh.setRange(0.1, 0.9)
        self._med_thresh.setSingleStep(0.05)
        self._med_thresh.setValue(d.get("medium_threshold", 0.50))
        form.addRow("MEDIUM threshold:", self._med_thresh)

        self._poll_interval = QSpinBox()
        self._poll_interval.setRange(1, 60)
        self._poll_interval.setSuffix(" seconds")
        self._poll_interval.setValue(d.get("poll_interval_seconds", 1))
        form.addRow("Poll interval:", self._poll_interval)

        content_layout.addWidget(detection_group)

        # ── Ensemble Weights ─────────────────────────────
        ensemble_group = QGroupBox("Ensemble Weights")
        e_form = QFormLayout(ensemble_group)
        e = self._settings.get("ensemble", {})

        self._rf_weight = QDoubleSpinBox()
        self._rf_weight.setRange(0.0, 1.0)
        self._rf_weight.setSingleStep(0.05)
        self._rf_weight.setValue(e.get("rf_weight", 0.60))
        e_form.addRow("RF weight:", self._rf_weight)

        self._qsvm_weight = QDoubleSpinBox()
        self._qsvm_weight.setRange(0.0, 1.0)
        self._qsvm_weight.setSingleStep(0.05)
        self._qsvm_weight.setValue(e.get("qsvm_weight", 0.40))
        e_form.addRow("QSVM weight:", self._qsvm_weight)

        self._quantum_mode = QCheckBox("Enable Quantum Mode (QSVM)")
        self._quantum_mode.setChecked(e.get("quantum_mode", True))
        e_form.addRow("", self._quantum_mode)

        self._dynamic_weights = QCheckBox("Dynamic weight adjustment")
        self._dynamic_weights.setChecked(e.get("dynamic_weighting", True))
        e_form.addRow("", self._dynamic_weights)

        content_layout.addWidget(ensemble_group)

        # ── Response Actions ─────────────────────────────
        response_group = QGroupBox("Automated Response")
        r_form = QFormLayout(response_group)
        r = self._settings.get("response", {})

        self._auto_kill = QCheckBox("Auto-kill process on HIGH")
        self._auto_kill.setChecked(r.get("auto_kill_high", True))
        r_form.addRow("", self._auto_kill)

        self._auto_quarantine = QCheckBox("Auto-quarantine file on HIGH")
        self._auto_quarantine.setChecked(r.get("auto_quarantine_high", True))
        r_form.addRow("", self._auto_quarantine)

        self._auto_block = QCheckBox("Auto-block network on HIGH")
        self._auto_block.setChecked(r.get("auto_block_network", True))
        r_form.addRow("", self._auto_block)

        self._require_admin = QCheckBox("Require admin approval for MEDIUM")
        self._require_admin.setChecked(r.get("require_admin_medium", True))
        r_form.addRow("", self._require_admin)

        content_layout.addWidget(response_group)

        # ── Notifications ────────────────────────────────
        notif_group = QGroupBox("Notifications")
        n_form = QFormLayout(notif_group)
        n = self._settings.get("notifications", {})

        self._desktop_notif = QCheckBox("Desktop notifications")
        self._desktop_notif.setChecked(n.get("desktop_notifications", True))
        n_form.addRow("", self._desktop_notif)

        content_layout.addWidget(notif_group)

        # ── Connection Mode ──────────────────────────────
        conn_group = QGroupBox("Connection Mode")
        conn_form = QFormLayout(conn_group)
        c = self._settings.get("connection", {})

        self._conn_mode = QComboBox()
        self._conn_mode.addItems(["API Mode (Flask backend)", "Direct Mode (ES + local ML)"])
        conn_mode_saved = c.get("mode", "api")
        self._conn_mode.setCurrentIndex(0 if conn_mode_saved == "api" else 1)
        conn_form.addRow("Mode:", self._conn_mode)

        self._api_url_edit = QLineEdit()
        self._api_url_edit.setPlaceholderText("http://127.0.0.1:5000")
        self._api_url_edit.setText(c.get("api_url", "http://127.0.0.1:5000"))
        conn_form.addRow("API URL:", self._api_url_edit)

        content_layout.addWidget(conn_group)
        content_layout.addStretch()

        scroll.setWidget(content)
        root.addWidget(scroll, stretch=1)

        # Save / Reset buttons
        btn_row = QHBoxLayout()
        self._btn_save = QPushButton("Save Settings")
        self._btn_save.setObjectName("btn_approve")
        self._btn_reset = QPushButton("Reset to Defaults")

        btn_row.addWidget(self._btn_save)
        btn_row.addWidget(self._btn_reset)
        btn_row.addStretch()
        root.addLayout(btn_row)

        self._btn_save.clicked.connect(self._save_settings)
        self._btn_reset.clicked.connect(self._reset_settings)

    def _save_settings(self):
        self._settings.setdefault("detection", {})["high_threshold"] = self._high_thresh.value()
        self._settings["detection"]["medium_threshold"] = self._med_thresh.value()
        self._settings["detection"]["poll_interval_seconds"] = self._poll_interval.value()

        self._settings.setdefault("ensemble", {})["rf_weight"] = self._rf_weight.value()
        self._settings["ensemble"]["qsvm_weight"] = self._qsvm_weight.value()
        self._settings["ensemble"]["quantum_mode"] = self._quantum_mode.isChecked()
        self._settings["ensemble"]["dynamic_weighting"] = self._dynamic_weights.isChecked()

        self._settings.setdefault("response", {})["auto_kill_high"] = self._auto_kill.isChecked()
        self._settings["response"]["auto_quarantine_high"] = self._auto_quarantine.isChecked()
        self._settings["response"]["auto_block_network"] = self._auto_block.isChecked()
        self._settings["response"]["require_admin_medium"] = self._require_admin.isChecked()

        self._settings.setdefault("notifications", {})["desktop_notifications"] = self._desktop_notif.isChecked()

        self._settings.setdefault("connection", {})["mode"] = (
            "api" if self._conn_mode.currentIndex() == 0 else "direct"
        )
        self._settings["connection"]["api_url"] = self._api_url_edit.text().strip() or "http://127.0.0.1:5000"

        try:
            with open(SETTINGS_PATH, "w") as f:
                yaml.dump(self._settings, f, default_flow_style=False)
            QMessageBox.information(self, "Settings Saved", "Settings saved and applied.")
            self.settings_changed.emit(self._settings)
        except Exception as e:
            QMessageBox.critical(self, "Save Error", str(e))

    def _reset_settings(self):
        self._high_thresh.setValue(0.80)
        self._med_thresh.setValue(0.50)
        self._poll_interval.setValue(1)
        self._rf_weight.setValue(0.60)
        self._qsvm_weight.setValue(0.40)
        self._quantum_mode.setChecked(True)
        self._dynamic_weights.setChecked(True)
        self._auto_kill.setChecked(True)
        self._auto_quarantine.setChecked(True)
        self._auto_block.setChecked(True)
        self._require_admin.setChecked(True)
        self._desktop_notif.setChecked(True)
        self._conn_mode.setCurrentIndex(0)
        self._api_url_edit.setText("http://127.0.0.1:5000")

    def get_current_settings(self) -> dict:
        return dict(self._settings)
