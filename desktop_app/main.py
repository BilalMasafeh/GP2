"""
Quantum EDR Desktop Application — Entry Point
Full PyQt6 dashboard with real-time alert feed, process tree,
admin controls, and settings panel.
Run: python3 desktop_app/main.py [--demo]
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QIcon, QColor
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QTabWidget, QWidget,
    QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QSplitter, QStatusBar, QMessageBox,
)

sys.path.insert(0, str(Path(__file__).parent.parent))

from desktop_app.dashboard import DashboardWidget
from desktop_app.alert_detail import AlertDetailWidget
from desktop_app.admin_controls import AdminControlsWidget
from desktop_app.settings_panel import SettingsPanel
from desktop_app.process_tree import ProcessTreeWidget

log = logging.getLogger(__name__)


def _load_stylesheet() -> str:
    # Prefer the new dark_theme.qss, fall back to the old styles.qss
    candidates = [
        Path(__file__).parent / "styles" / "dark_theme.qss",
        Path(__file__).parent / "styles.qss",
    ]
    for p in candidates:
        if p.exists():
            return p.read_text()
    return ""


class QuantumEDRWindow(QMainWindow):
    """Main application window — wires all components together."""

    def __init__(self, start_demo: bool = False):
        super().__init__()
        self._start_demo = start_demo
        self._api_url = self._resolve_api_url()
        self._components = self._init_components()
        self._setup_window()
        self._setup_ui()
        self._connect_signals()
        self._start_background_tasks()
        if start_demo:
            self._toggle_demo(True)

    @staticmethod
    def _resolve_api_url() -> str:
        """Return the API URL from settings if mode=api, else empty string."""
        try:
            import yaml
            from pathlib import Path
            cfg_path = Path(__file__).parent.parent / "config" / "edr-settings.yaml"
            with open(cfg_path) as fh:
                cfg = yaml.safe_load(fh) or {}
            conn = cfg.get("connection", {})
            if conn.get("mode", "api") == "api":
                return conn.get("api_url", "http://127.0.0.1:5000")
        except Exception:
            pass
        return "http://127.0.0.1:5000"

    # ── Backend component init ────────────────────────────────────────────────

    def _init_components(self) -> dict:
        components = {
            "notifier": None, "response_engine": None,
            "quarantine": None, "network": None,
            "es_connector": None, "ensemble": None,
        }

        _safe_init(components, "notifier", _load_notifier)
        _safe_init(components, "quarantine", _load_quarantine)
        _safe_init(components, "network", _load_network)
        _safe_init(components, "response_engine",
                   lambda: _load_response_engine(components))
        _safe_init(components, "es_connector", _load_es)
        _safe_init(components, "ensemble", _load_ensemble)
        return components

    # ── Window / UI setup ─────────────────────────────────────────────────────

    def _setup_window(self):
        self.setWindowTitle("Quantum EDR — Endpoint Detection & Response")
        self.setMinimumSize(1280, 820)
        self.resize(1480, 920)

    def _setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # ── Header bar ────────────────────────────────────────────────────────
        header = QWidget()
        header.setFixedHeight(52)
        header.setStyleSheet("""
            background: #080c14;
            border-bottom: 1px solid #1e293b;
        """)
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(16, 0, 16, 0)
        h_layout.setSpacing(12)

        # Logo
        logo = QLabel("⬡  QUANTUM EDR")
        logo.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))
        logo.setStyleSheet("color: #3b82f6; letter-spacing: 3px;")

        # Quantum mode badge
        self._quantum_badge = QLabel("⬡  Initializing…")
        self._quantum_badge.setFixedWidth(200)
        self._quantum_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._quantum_badge.setStyleSheet("""
            background: #1e293b; color: #64748b;
            border-radius: 5px; padding: 4px 10px;
            font-size: 11px; font-weight: 600;
        """)

        # Demo mode toggle
        self._demo_btn = QPushButton("⚡  Demo Mode")
        self._demo_btn.setObjectName("btn_demo")
        self._demo_btn.setCheckable(True)
        self._demo_btn.setFixedHeight(30)
        self._demo_btn.setFixedWidth(130)
        self._demo_btn.setToolTip("Generate synthetic alerts for demonstration")

        # Clock
        self._clock = QLabel()
        self._clock.setStyleSheet("color: #475569; font-size: 12px;")

        h_layout.addWidget(logo)
        h_layout.addStretch()
        h_layout.addWidget(self._quantum_badge)
        h_layout.addWidget(self._demo_btn)
        h_layout.addSpacing(8)
        h_layout.addWidget(self._clock)

        main_layout.addWidget(header)

        # ── Main tab widget ───────────────────────────────────────────────────
        self._tabs = QTabWidget()
        self._tabs.setDocumentMode(True)

        # Tab 1: Dashboard + Alert Detail
        tab_dashboard = QWidget()
        dash_layout = QHBoxLayout(tab_dashboard)
        dash_layout.setContentsMargins(0, 0, 0, 0)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self._dashboard = DashboardWidget(
            notifier=self._components["notifier"],
            es_connector=self._components["es_connector"],
            api_url=self._api_url,
        )
        self._alert_detail = AlertDetailWidget()

        splitter.addWidget(self._dashboard)
        splitter.addWidget(self._alert_detail)
        splitter.setSizes([820, 420])
        dash_layout.addWidget(splitter)

        self._tabs.addTab(tab_dashboard, "  Dashboard  ")

        # Tab 2: Process Tree
        self._process_tree = ProcessTreeWidget()
        self._tabs.addTab(self._process_tree, "  Processes  ")

        # Tab 3: Admin Controls
        self._admin = AdminControlsWidget(
            response_engine=self._components["response_engine"],
            quarantine=self._components["quarantine"],
            network=self._components["network"],
        )
        self._tabs.addTab(self._admin, "  Admin Controls  ")

        # Tab 4: Settings
        self._settings = SettingsPanel()
        self._tabs.addTab(self._settings, "  Settings  ")

        main_layout.addWidget(self._tabs, stretch=1)

        # ── Status bar ────────────────────────────────────────────────────────
        self._status = QStatusBar()
        self.setStatusBar(self._status)
        self._status.showMessage("  Quantum EDR ready — monitoring endpoints")

        self._update_quantum_badge()

    def _update_quantum_badge(self):
        ensemble = self._components.get("ensemble")
        qsvm_active = (ensemble is not None
                       and hasattr(ensemble, "_qsvm_available")
                       and ensemble._qsvm_available)
        if qsvm_active:
            self._quantum_badge.setText("⚡  Quantum: ACTIVE")
            self._quantum_badge.setStyleSheet("""
                background: #14532d30; color: #10b981;
                border: 1px solid #10b98140;
                border-radius: 5px; padding: 4px 10px;
                font-size: 11px; font-weight: 600;
            """)
            self._dashboard.set_quantum_status(True, 0.6, 0.4)
        else:
            self._quantum_badge.setText("⬡  Quantum: RF-only")
            self._quantum_badge.setStyleSheet("""
                background: #1e3a8a30; color: #60a5fa;
                border: 1px solid #3b82f640;
                border-radius: 5px; padding: 4px 10px;
                font-size: 11px; font-weight: 600;
            """)
            self._dashboard.set_quantum_status(False)

    # ── Signal connections ────────────────────────────────────────────────────

    def _connect_signals(self):
        self._dashboard.alert_selected.connect(self._alert_detail.show_alert)
        self._alert_detail.action_requested.connect(self._handle_action)
        self._admin.action_executed.connect(
            lambda desc, ok: self._status.showMessage(
                f"  {'✓' if ok else '✗'} {desc}", 3000
            )
        )
        self._settings.settings_changed.connect(self._apply_settings)
        self._demo_btn.toggled.connect(self._toggle_demo)

    # ── Background tasks ──────────────────────────────────────────────────────

    def _start_background_tasks(self):
        self._clock_timer = QTimer()
        self._clock_timer.timeout.connect(self._update_clock)
        self._clock_timer.start(1000)
        self._update_clock()

        self._tree_timer = QTimer()
        self._tree_timer.timeout.connect(self._process_tree.refresh)
        self._tree_timer.start(5000)
        self._process_tree.refresh()

    def _update_clock(self):
        import time as _t
        self._clock.setText(_t.strftime("%Y-%m-%d  %H:%M:%S"))

    # ── Demo mode ─────────────────────────────────────────────────────────────

    def _toggle_demo(self, enabled: bool):
        self._dashboard.enable_demo_mode(enabled)
        if enabled:
            self._status.showMessage("  ⚡ Demo mode active — generating synthetic security events", 4000)
            self._demo_btn.setText("⚡  Demo: ON")
        else:
            self._status.showMessage("  Demo mode disabled — live monitoring", 2000)
            self._demo_btn.setText("⚡  Demo Mode")

    # ── Action handling ───────────────────────────────────────────────────────

    def _handle_action(self, action: str, alert: dict):
        if self._api_url:
            self._handle_action_api(action, alert)
        else:
            self._handle_action_direct(action, alert)

    def _handle_action_api(self, action: str, alert: dict):
        """Route response actions through the Flask API."""
        import urllib.request
        import json as _json

        pid = (alert.get("process_info", {}).get("pid") or alert.get("process_id"))

        def _post(endpoint: str, body: dict) -> dict:
            data = _json.dumps(body).encode()
            req = urllib.request.Request(
                f"{self._api_url}{endpoint}",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return _json.loads(resp.read().decode())

        try:
            if action == "kill" and pid:
                result = _post("/api/response/kill", {"pid": int(pid)})
                self._status.showMessage(
                    f"  {'✓ Killed' if result.get('success') else '✗ Kill failed'} PID {pid}", 3000)
            elif action == "quarantine":
                path = alert.get("process_info", {}).get("path", "")
                if path:
                    result = _post("/api/response/quarantine", {"path": path})
                    self._status.showMessage(
                        f"  {'✓ Quarantined' if result.get('success') else '✗ Failed'} {path}", 3000)
            elif action == "block_ip":
                ip = alert.get("process_info", {}).get("dest_ip", "")
                if ip:
                    result = _post("/api/response/block", {"ip": ip})
                    self._status.showMessage(
                        f"  {'✓ Blocked' if result.get('success') else '✗ Failed'} IP {ip}", 3000)
            elif action == "mark_safe":
                self._status.showMessage("  Event marked safe by admin.", 3000)
        except Exception as e:
            self._status.showMessage(f"  ✗ API action failed: {e}", 4000)

    def _handle_action_direct(self, action: str, alert: dict):
        """Direct response — calls local response engine (no API)."""
        engine = self._components.get("response_engine")
        if not engine:
            QMessageBox.warning(self, "Unavailable",
                                "Response engine not initialized.\nRun training first.")
            return
        pid = (alert.get("process_info", {}).get("pid")
               or alert.get("process_id"))

        if action == "kill" and pid:
            result = engine._process_mgr.kill_process(int(pid), "Manual admin kill")
            self._status.showMessage(
                f"  {'✓ Killed' if result['success'] else '✗ Kill failed'} PID {pid}", 3000)
        elif action == "quarantine":
            path = alert.get("process_info", {}).get("path", "")
            if path and engine._quarantine:
                result = engine._quarantine.quarantine(path, "Manual admin quarantine")
                self._status.showMessage(
                    f"  {'✓ Quarantined' if result['success'] else '✗ Failed'} {path}", 3000)
        elif action == "block_ip":
            ip = alert.get("process_info", {}).get("dest_ip", "")
            if ip and engine._network:
                result = engine._network.block_ip(ip)
                self._status.showMessage(
                    f"  {'✓ Blocked' if result['success'] else '✗ Failed'} IP {ip}", 3000)
        elif action == "mark_safe":
            self._status.showMessage("  Event marked safe by admin.", 3000)

    def _apply_settings(self, settings: dict):
        engine = self._components.get("response_engine")
        if engine:
            d = settings.get("detection", {})
            engine.high_threshold = d.get("high_threshold", 0.80)
            engine.medium_threshold = d.get("medium_threshold", 0.50)
            r = settings.get("response", {})
            engine.auto_kill_high = r.get("auto_kill_high", True)
            engine.auto_quarantine_high = r.get("auto_quarantine_high", True)
            engine.auto_block_network = r.get("auto_block_network", True)
            engine.require_admin_medium = r.get("require_admin_medium", True)

        # Update API URL from connection settings
        conn = settings.get("connection", {})
        if conn.get("mode", "api") == "api":
            self._api_url = conn.get("api_url", "http://127.0.0.1:5000")
        else:
            self._api_url = ""

        self._status.showMessage("  Settings applied (restart for connection changes).", 2000)

    def closeEvent(self, event):
        self._dashboard._poller.stop()
        self._dashboard._demo_timer.stop()
        self._clock_timer.stop()
        self._tree_timer.stop()
        event.accept()


# ── Component loaders ─────────────────────────────────────────────────────────

def _safe_init(d: dict, key: str, loader):
    try:
        d[key] = loader()
    except Exception as e:
        log.warning(f"Component '{key}' unavailable: {e}")


def _load_notifier():
    from response.alert_notifier import AlertNotifier
    return AlertNotifier(desktop_notifications=False)


def _load_quarantine():
    from response.file_quarantine import FileQuarantine
    return FileQuarantine()


def _load_network():
    from response.network_isolator import NetworkIsolator
    return NetworkIsolator()


def _load_response_engine(components: dict):
    from response.response_engine import ResponseEngine
    engine = ResponseEngine(desktop_notifications=False)
    for attr, key in [("_quarantine", "quarantine"),
                      ("_network", "network"),
                      ("_notifier", "notifier")]:
        if components.get(key):
            setattr(engine, attr, components[key])
    return engine


def _load_es():
    from pipeline.es_connector import ESConnector
    return ESConnector()


def _load_ensemble():
    from ml_engine.ensemble.fallback_handler import load_best_available_ensemble
    return load_best_available_ensemble()


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    demo_mode = "--demo" in sys.argv

    app = QApplication(sys.argv)
    app.setApplicationName("Quantum EDR")
    app.setOrganizationName("QuantumSec")

    qss = _load_stylesheet()
    if qss:
        app.setStyleSheet(qss)

    window = QuantumEDRWindow(start_demo=demo_mode)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
