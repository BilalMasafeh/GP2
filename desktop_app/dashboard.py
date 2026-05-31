"""
Main Dashboard: real-time alert feed, threat gauge, live chart, model breakdown.
Supports three modes:
  API mode    — polls Flask backend (http://127.0.0.1:5000/api/alerts); default
  Live mode   — polls Elasticsearch / AlertNotifier queue for real events
  Demo mode   — generates realistic synthetic alerts for committee demonstrations
"""

from __future__ import annotations

import json
import random
import time
import urllib.request
from collections import deque
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QObject
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QSizePolicy, QSplitter,
)

from desktop_app.widgets.threat_gauge import ThreatGauge
from desktop_app.widgets.live_chart import LiveEventChart
from desktop_app.widgets.stats_cards import StatsCard, QuantumStatusCard
from desktop_app.widgets.model_breakdown import ModelBreakdownWidget
from desktop_app.widgets.alert_table import AlertTableWidget

SEVERITY_COLORS = {
    "HIGH":   QColor("#ef4444"),
    "MEDIUM": QColor("#f59e0b"),
    "LOW":    QColor("#10b981"),
}


# ── Demo data generator (self-contained for when no ES) ──────────────────────

class _DemoGen:
    """Minimal inline demo generator — produces realistic synthetic alerts."""

    _SCENARIOS = [
        {"name": "powershell.exe", "score": 0.92, "cat": "Execution",       "sev": "HIGH"},
        {"name": "mshta.exe",      "score": 0.88, "cat": "Defense Evasion", "sev": "HIGH"},
        {"name": "regsvr32.exe",   "score": 0.84, "cat": "Persistence",     "sev": "HIGH"},
        {"name": "wscript.exe",    "score": 0.79, "cat": "C2",              "sev": "MEDIUM"},
        {"name": "cmd.exe",        "score": 0.74, "cat": "Discovery",       "sev": "MEDIUM"},
        {"name": "rundll32.exe",   "score": 0.68, "cat": "Lateral Movement","sev": "MEDIUM"},
        {"name": "svchost.exe",    "score": 0.58, "cat": "Privilege Esc.",  "sev": "MEDIUM"},
        {"name": "notepad.exe",    "score": 0.09, "cat": "Normal Activity", "sev": "LOW"},
        {"name": "chrome.exe",     "score": 0.05, "cat": "Normal Activity", "sev": "LOW"},
        {"name": "explorer.exe",   "score": 0.03, "cat": "Normal Activity", "sev": "LOW"},
    ]

    def __init__(self, quantum: bool = True):
        self._quantum = quantum
        self._counter = 0

    def next(self) -> dict:
        import uuid
        from datetime import datetime, timezone
        self._counter += 1
        sc = random.choice(self._SCENARIOS)
        noise = random.gauss(0, 0.05)
        rf = max(0.0, min(1.0, sc["score"] + noise))
        qsvm = max(0.0, min(1.0, sc["score"] + random.gauss(0, 0.07))) if self._quantum else 0.5
        final = (0.6 * rf + 0.4 * qsvm) if self._quantum else rf
        final = max(0.0, min(1.0, final))

        if final >= 0.80:
            sev = "HIGH"
        elif final >= 0.50:
            sev = "MEDIUM"
        else:
            sev = "LOW"

        action = ("Killed + Quarantined" if sev == "HIGH"
                  else "Quarantined" if sev == "MEDIUM"
                  else "Logged")
        return {
            "alert_id":    str(uuid.uuid4()),
            "timestamp":   datetime.now(timezone.utc).isoformat(),
            "severity":    sev,
            "title":       f"{sc['cat']} — {sc['name']}",
            "description": f"Suspicious activity detected in {sc['name']}",
            "score":       round(final, 4),
            "rf_score":    round(rf, 4),
            "qsvm_score":  round(qsvm, 4),
            "quantum_used": self._quantum,
            "action_taken": action,
            "attack_category": sc["cat"],
            "process_info": {
                "name":      sc["name"],
                "path":      f"C:\\Windows\\System32\\{sc['name']}",
                "cmd":       f"{sc['name']} /c suspicious_command_here",
                "pid":       random.randint(1000, 65000),
                "parent_pid": random.randint(500, 999),
                "user":      random.choice(["SYSTEM", "DOMAIN\\admin", "DOMAIN\\user"]),
                "dest_ip":   f"10.{random.randint(0,9)}.{random.randint(0,254)}.{random.randint(1,254)}",
                "dest_port": random.choice([80, 443, 4444, 8080, 1337]) if final > 0.5 else 0,
                "md5":       "".join(random.choices("0123456789abcdef", k=32)),
                "sha256":    "".join(random.choices("0123456789abcdef", k=64)),
            },
        }


# ── Poller (Live mode) ────────────────────────────────────────────────────────

class AlertPoller(QObject):
    """Polls AlertNotifier queue and/or Elasticsearch for live events."""

    new_alerts = pyqtSignal(list)
    connection_status = pyqtSignal(bool, str)

    def __init__(self, notifier=None, es_connector=None, poll_interval_ms: int = 1500):
        super().__init__()
        self._notifier = notifier
        self._es = es_connector
        self._timer = QTimer()
        self._timer.setInterval(poll_interval_ms)
        self._timer.timeout.connect(self._poll)

    def start(self):  self._timer.start()
    def stop(self):   self._timer.stop()

    def _poll(self):
        alerts = []

        if self._notifier:
            try:
                pending = self._notifier.get_pending(max_alerts=50)
                alerts.extend([a.to_dict() if hasattr(a, "to_dict") else a for a in pending])
            except Exception:
                pass

        if self._es:
            try:
                if self._es.is_connected:
                    for ev in self._es.get_recent_events(since_minutes=1, max_events=20):
                        if ev.get("edr_severity"):
                            alerts.append({
                                "alert_id":   ev.get("_id", ""),
                                "timestamp":  ev.get("@timestamp", ""),
                                "severity":   ev.get("edr_severity", "LOW"),
                                "title":      ev.get("event_type", "Event"),
                                "description": ev.get("process_image", ""),
                                "score":      ev.get("edr_score", 0.0),
                                "rf_score":   ev.get("edr_rf_score", 0.0),
                                "qsvm_score": ev.get("edr_qsvm_score", 0.0),
                            })
                    self.connection_status.emit(True, "Elasticsearch connected")
                else:
                    self.connection_status.emit(False, "Elasticsearch offline")
            except Exception:
                self.connection_status.emit(False, "Elasticsearch error")

        if alerts:
            self.new_alerts.emit(alerts)


# ── API Poller (API mode) ─────────────────────────────────────────────────────

class ApiPoller(QObject):
    """Polls the Flask backend at /api/alerts for enriched events."""

    new_alerts = pyqtSignal(list)
    connection_status = pyqtSignal(bool, str)
    quantum_status_changed = pyqtSignal(bool)  # True = quantum active

    def __init__(self, api_url: str = "http://127.0.0.1:5000", poll_interval_ms: int = 1500):
        super().__init__()
        self._api_url = api_url.rstrip("/")
        self._timer = QTimer()
        self._timer.setInterval(poll_interval_ms)
        self._timer.timeout.connect(self._poll)

    def start(self):  self._timer.start()
    def stop(self):   self._timer.stop()

    def _poll(self):
        try:
            url = f"{self._api_url}/api/alerts?since=2&limit=20"
            req = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                data = json.loads(resp.read().decode())
        except Exception:
            self.connection_status.emit(False, "API server offline")
            return

        self.connection_status.emit(True, "API connected")
        quantum_active = data.get("quantum_status", "classical-only") == "active"
        self.quantum_status_changed.emit(quantum_active)

        alerts = []
        for ev in data.get("alerts", []):
            ml = ev.get("ml_analysis", {})
            severity = ml.get("severity", "LOW")
            score = ml.get("final_score", 0.0) or 0.0
            alert = {
                "alert_id":     ev.get("id", ""),
                "timestamp":    ev.get("timestamp", ""),
                "severity":     severity,
                "title":        f"{ev.get('event_type', 'Event')} — {ev.get('process_name', 'Unknown')}",
                "description":  ev.get("command_line") or ev.get("process_image", ""),
                "score":        round(float(score), 4),
                "rf_score":     round(float(ml.get("rf_score", 0.0) or 0.0), 4),
                "qsvm_score":   round(float(ml.get("qsvm_score", 0.0) or 0.0), 4),
                "quantum_used": quantum_active,
                "action_taken": "API Detection",
                "process_info": {
                    "name":      ev.get("process_name", ""),
                    "path":      ev.get("process_image", ""),
                    "cmd":       ev.get("command_line", ""),
                    "pid":       0,
                    "dest_ip":   ev.get("dest_ip", ""),
                    "dest_port": ev.get("dest_port", 0),
                },
                "_raw": ev,
            }
            alerts.append(alert)

        if alerts:
            self.new_alerts.emit(alerts)


# ── Main Dashboard Widget ─────────────────────────────────────────────────────

class DashboardWidget(QWidget):
    """
    The hero screen: gauge + live chart + stats cards + model breakdown + alert table.
    """

    alert_selected = pyqtSignal(dict)

    def __init__(self, notifier=None, es_connector=None, api_url: str = "", parent=None):
        super().__init__(parent)
        self._counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        self._demo_mode = False
        self._demo_gen = _DemoGen(quantum=True)
        self._chart_tick = {"safe": 0, "suspicious": 0, "malicious": 0}
        self._api_url = api_url

        self._setup_ui()
        self._setup_poller(notifier, es_connector)
        self._setup_demo_timer()
        self._load_history_from_db()

    # ── UI construction ───────────────────────────────────────────────────────

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 8, 12, 8)
        root.setSpacing(8)

        # ── Row 1: stats cards ────────────────────────────────────────────────
        stats_row = QHBoxLayout()
        stats_row.setSpacing(8)

        self._card_total = StatsCard("TOTAL EVENTS", "📊", "#3b82f6")
        self._card_high  = StatsCard("HIGH THREATS",  "🔴", "#ef4444")
        self._card_med   = StatsCard("MEDIUM",        "🟡", "#f59e0b")
        self._card_low   = StatsCard("SAFE",          "🟢", "#10b981")
        self._card_qstatus = QuantumStatusCard()

        for card in [self._card_total, self._card_high, self._card_med,
                     self._card_low, self._card_qstatus]:
            stats_row.addWidget(card)

        root.addLayout(stats_row)

        # ── Row 2: gauge + chart + model breakdown ────────────────────────────
        vis_row = QHBoxLayout()
        vis_row.setSpacing(8)

        # Gauge card
        gauge_card = QFrame()
        gauge_card.setObjectName("StatsCard")
        gauge_card.setStyleSheet("""
            QFrame#StatsCard {
                background: #111827; border: 1px solid #1e293b;
                border-radius: 12px;
            }
        """)
        gauge_layout = QVBoxLayout(gauge_card)
        gauge_layout.setContentsMargins(8, 8, 8, 4)
        title_lbl = QLabel("SYSTEM THREAT LEVEL")
        title_lbl.setStyleSheet("color: #64748b; font-size: 10px; font-weight: 700; letter-spacing: 1px;")
        title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        gauge_layout.addWidget(title_lbl)
        self._gauge = ThreatGauge(title="Threat Level")
        gauge_layout.addWidget(self._gauge, stretch=1)
        gauge_card.setFixedWidth(220)
        vis_row.addWidget(gauge_card)

        # Live chart card
        chart_card = QFrame()
        chart_card.setObjectName("StatsCard")
        chart_card.setStyleSheet("""
            QFrame#StatsCard {
                background: #111827; border: 1px solid #1e293b;
                border-radius: 12px;
            }
        """)
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(8, 8, 8, 4)
        chart_title = QLabel("LIVE EVENT TIMELINE")
        chart_title.setStyleSheet("color: #64748b; font-size: 10px; font-weight: 700; letter-spacing: 1px;")
        chart_layout.addWidget(chart_title)
        self._chart = LiveEventChart()
        chart_layout.addWidget(self._chart, stretch=1)
        vis_row.addWidget(chart_card, stretch=1)

        # Model breakdown
        self._breakdown = ModelBreakdownWidget()
        self._breakdown.setFixedWidth(240)
        vis_row.addWidget(self._breakdown)

        root.addLayout(vis_row)

        # ── Row 3: connection banner ──────────────────────────────────────────
        self._banner = QLabel()
        self._banner.setObjectName("connection_banner")
        self._banner.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._banner.setFixedHeight(28)
        self._banner.hide()
        root.addWidget(self._banner)

        # ── Row 4: alert table ────────────────────────────────────────────────
        self._alert_table = AlertTableWidget()
        self._alert_table.alert_selected.connect(self.alert_selected)
        root.addWidget(self._alert_table, stretch=1)

    # ── Polling / Demo ────────────────────────────────────────────────────────

    def _setup_poller(self, notifier, es_connector):
        if self._api_url:
            self._poller = ApiPoller(api_url=self._api_url)
            self._poller.new_alerts.connect(self._on_new_alerts)
            self._poller.connection_status.connect(self._on_connection_status)
            self._poller.quantum_status_changed.connect(self._on_api_quantum_status)
        else:
            self._poller = AlertPoller(notifier=notifier, es_connector=es_connector)
            self._poller.new_alerts.connect(self._on_new_alerts)
            self._poller.connection_status.connect(self._on_connection_status)
        self._poller.start()

    def _setup_demo_timer(self):
        self._demo_timer = QTimer()
        self._demo_timer.setInterval(1800)
        self._demo_timer.timeout.connect(self._emit_demo_alert)

        # Chart tick timer (always running)
        self._chart_timer = QTimer()
        self._chart_timer.setInterval(2000)
        self._chart_timer.timeout.connect(self._push_chart_tick)
        self._chart_timer.start()

    def enable_demo_mode(self, enabled: bool):
        """Toggle demo mode on/off."""
        self._demo_mode = enabled
        if enabled:
            self._demo_timer.start()
            self._on_connection_status(True, "Demo mode active — synthetic data")
        else:
            self._demo_timer.stop()

    def _emit_demo_alert(self):
        alert = self._demo_gen.next()
        self._on_new_alerts([alert])

    def _push_chart_tick(self):
        self._chart.add_tick(
            safe=self._chart_tick["safe"],
            suspicious=self._chart_tick["suspicious"],
            malicious=self._chart_tick["malicious"],
        )
        self._chart_tick = {"safe": 0, "suspicious": 0, "malicious": 0}

    # ── Data ingestion ────────────────────────────────────────────────────────

    def _on_new_alerts(self, alerts: list):
        for a in alerts:
            sev = a.get("severity", "LOW")
            self._counts[sev] = self._counts.get(sev, 0) + 1
            if sev == "HIGH":
                self._chart_tick["malicious"] += 1
            elif sev == "MEDIUM":
                self._chart_tick["suspicious"] += 1
            else:
                self._chart_tick["safe"] += 1

        # Update stats cards
        total = sum(self._counts.values())
        self._card_total.set_value(total)
        self._card_high.set_value(self._counts["HIGH"])
        self._card_med.set_value(self._counts["MEDIUM"])
        self._card_low.set_value(self._counts["LOW"])

        # Gauge: weighted threat level from last 10 alerts
        if alerts:
            last = alerts[0]
            score = last.get("score", 0.0)
            self._gauge.set_value(score)
            self._breakdown.update_scores(
                rf=last.get("rf_score", 0.0),
                qsvm=last.get("qsvm_score", 0.0),
                final=score,
                severity=last.get("severity", ""),
            )

            # Trend on HIGH card
            if self._counts["HIGH"] > 0:
                self._card_high.set_trend(f"{self._counts['HIGH']} total", positive=False)

        # Feed alert table
        self._alert_table.add_alerts(alerts)

    def _on_connection_status(self, connected: bool, msg: str):
        if self._demo_mode and "Demo" in msg:
            self._banner.setText(f"  ⚡  {msg}")
            self._banner.setObjectName("connection_banner_ok")
            self._banner.setStyleSheet("""
                QLabel {
                    background: #312e8140;
                    color: #a5b4fc;
                    border-radius: 6px;
                    padding: 4px 12px;
                    font-weight: 600;
                    font-size: 11px;
                }
            """)
            self._banner.show()
        elif connected:
            self._banner.hide()
        else:
            self._banner.setText(f"  ⚠  {msg} — showing cached data")
            self._banner.setObjectName("connection_banner")
            self._banner.setStyleSheet("""
                QLabel {
                    background: #7c2d1240;
                    color: #fca5a5;
                    border-radius: 6px;
                    padding: 4px 12px;
                    font-weight: 600;
                    font-size: 11px;
                }
            """)
            self._banner.show()

    def _load_history_from_db(self, limit: int = 100):
        """Pre-populate the alert table with recent history from SQLite on startup."""
        try:
            from pipeline.database import get_db
            rows = get_db().get_alerts(limit=limit)
        except Exception:
            return
        if not rows:
            return
        alerts = []
        for row in rows:
            alerts.append({
                "alert_id":     str(row.get("id", "")),
                "timestamp":    row.get("timestamp", ""),
                "severity":     row.get("severity", "LOW"),
                "title":        f"{row.get('event_type', 'Event')} — {row.get('process_name', 'Unknown')}",
                "description":  row.get("command_line", "") or row.get("process_image", ""),
                "score":        float(row.get("final_score", 0.0) or 0.0),
                "rf_score":     float(row.get("rf_score", 0.0) or 0.0),
                "qsvm_score":   float(row.get("qsvm_score", 0.0) or 0.0),
                "quantum_used": False,
                "action_taken": "Historical",
                "process_info": {
                    "name": row.get("process_name", ""),
                    "path": row.get("process_image", ""),
                    "cmd":  row.get("command_line", ""),
                },
            })
        if alerts:
            self._on_new_alerts(alerts)

    def _on_api_quantum_status(self, active: bool):
        self.set_quantum_status(active, rf_w=0.6 if active else 1.0, qsvm_w=0.4 if active else 0.0)

    def set_quantum_status(self, active: bool, rf_w: float = 1.0, qsvm_w: float = 0.0):
        self._card_qstatus.set_quantum_active(active, rf_w, qsvm_w)
        self._demo_gen._quantum = active
