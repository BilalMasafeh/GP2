"""
Alert notification system:
- Structured log file with severity levels
- Desktop toast notifications (plyer / win10toast)
- In-memory queue for the dashboard to consume
"""

from __future__ import annotations

import json
import logging
import platform
import queue
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional

log = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"

def _resolve_alerts_dir() -> Path:
    # data/alerts/ is preferred for dev; production paths are fallbacks
    candidates = [
        Path(__file__).parent.parent / "data" / "alerts",
        Path("C:/QuantumEDR/logs") if IS_WINDOWS else Path("/opt/quantum-edr/logs"),
        Path.home() / ".quantum-edr" / "logs",
        Path("logs"),
    ]
    for p in candidates:
        try:
            p.mkdir(parents=True, exist_ok=True)
            return p
        except PermissionError:
            continue
    return Path(".")

ALERTS_DIR = _resolve_alerts_dir()
ALERT_LOG = ALERTS_DIR / "alerts.jsonl"


@dataclass
class Alert:
    alert_id: str
    timestamp: str
    severity: str          # HIGH | MEDIUM | LOW
    title: str
    description: str
    process_info: Dict
    score: float
    rf_score: float
    qsvm_score: float
    actions_taken: List[str]
    acknowledged: bool = False

    def to_dict(self) -> Dict:
        return asdict(self)


class AlertNotifier:
    """
    Central alert dispatcher.
    Thread-safe: producers call notify(), consumers call get_pending().
    """

    # Global in-memory queue — dashboard polls this
    _pending: queue.Queue = queue.Queue(maxsize=10_000)
    _lock = threading.Lock()
    _history: List[Alert] = []
    _max_history = 10_000

    def __init__(self, desktop_notifications: bool = True):
        self._desktop = desktop_notifications
        self._alert_count = 0
        # Load recent history from disk so alerts survive app restarts.
        # Production would use SQLite or Elasticsearch for scalable persistence;
        # JSON/JSONL files are sufficient for a PoC.
        self._load_history_from_disk()

    def notify(
        self,
        severity: str,
        title: str,
        description: str,
        score: float = 0.0,
        rf_score: float = 0.0,
        qsvm_score: float = 0.0,
        process_info: Optional[Dict] = None,
        actions_taken: Optional[List[str]] = None,
    ) -> Alert:
        """Create and dispatch an alert."""
        with self._lock:
            self._alert_count += 1
            alert_id = f"ALERT-{int(time.time() * 1000)}-{self._alert_count:05d}"

        alert = Alert(
            alert_id=alert_id,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            severity=severity,
            title=title,
            description=description,
            process_info=process_info or {},
            score=score,
            rf_score=rf_score,
            qsvm_score=qsvm_score,
            actions_taken=actions_taken or [],
        )

        # Log to file
        self._log_to_file(alert)

        # Queue for dashboard
        try:
            self._pending.put_nowait(alert)
        except queue.Full:
            log.warning("Alert queue full — dropping oldest")
            try:
                self._pending.get_nowait()
                self._pending.put_nowait(alert)
            except Exception:
                pass

        # History
        with self._lock:
            self._history.append(alert)
            if len(self._history) > self._max_history:
                self._history.pop(0)

        # Desktop notification (async to avoid blocking)
        if self._desktop:
            threading.Thread(
                target=self._send_desktop_notification,
                args=(alert,),
                daemon=True,
            ).start()

        log_fn = log.critical if severity == "HIGH" else (log.warning if severity == "MEDIUM" else log.info)
        log_fn(f"[ALERT] {severity} | {title} | score={score:.3f}")
        return alert

    def notify_high(self, title: str, description: str = "", **kwargs) -> Alert:
        return self.notify("HIGH", title, description, **kwargs)

    def notify_medium(self, title: str, description: str = "", **kwargs) -> Alert:
        return self.notify("MEDIUM", title, description, **kwargs)

    def notify_low(self, title: str, description: str = "", **kwargs) -> Alert:
        return self.notify("LOW", title, description, **kwargs)

    def get_pending(self, max_alerts: int = 50) -> List[Alert]:
        """Drain pending alerts for the dashboard."""
        alerts = []
        for _ in range(max_alerts):
            try:
                alerts.append(self._pending.get_nowait())
            except queue.Empty:
                break
        return alerts

    def get_history(self, limit: int = 100, severity: Optional[str] = None) -> List[Alert]:
        with self._lock:
            hist = list(self._history)
        if severity:
            hist = [a for a in hist if a.severity == severity]
        return hist[-limit:]

    def acknowledge(self, alert_id: str, admin_user: str = "admin") -> bool:
        with self._lock:
            for alert in self._history:
                if alert.alert_id == alert_id:
                    alert.acknowledged = True
                    log.info(f"[ALERT] {alert_id} acknowledged by {admin_user}")
                    return True
        return False

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _load_history_from_disk(self, max_recent: int = 200):
        """
        Replay up to `max_recent` alerts from the JSONL log into the in-memory
        queue so the dashboard shows recent history after an app restart.
        """
        if not ALERT_LOG.exists():
            return
        try:
            lines = ALERT_LOG.read_text(encoding="utf-8").splitlines()
            for line in lines[-max_recent:]:
                try:
                    d = json.loads(line)
                    alert = Alert(
                        alert_id=d.get("alert_id", ""),
                        timestamp=d.get("timestamp", ""),
                        severity=d.get("severity", "LOW"),
                        title=d.get("title", ""),
                        description=d.get("description", ""),
                        process_info=d.get("process_info", {}),
                        score=d.get("score", 0.0),
                        rf_score=d.get("rf_score", 0.0),
                        qsvm_score=d.get("qsvm_score", 0.0),
                        actions_taken=d.get("actions_taken", []),
                        acknowledged=d.get("acknowledged", False),
                    )
                    with self._lock:
                        self._history.append(alert)
                    try:
                        self._pending.put_nowait(alert)
                    except queue.Full:
                        pass
                except (json.JSONDecodeError, TypeError):
                    continue
            log.info(f"[ALERT] Loaded {len(self._history)} historical alerts from disk")
        except Exception as e:
            log.warning(f"[ALERT] Could not load history from disk: {e}")

    @staticmethod
    def _log_to_file(alert: Alert):
        try:
            with open(ALERT_LOG, "a") as fh:
                fh.write(json.dumps(alert.to_dict()) + "\n")
        except Exception as e:
            log.error(f"Alert log write failed: {e}")
        # SQLite — primary structured store (JSONL is the backup)
        try:
            from pipeline.database import get_db
            get_db().log_alert(alert.to_dict())
        except Exception as e:
            log.debug(f"DB alert write failed (non-fatal): {e}")

    def _send_desktop_notification(self, alert: Alert):
        """Send a desktop toast notification. Best-effort — never raises."""
        try:
            if IS_WINDOWS:
                from win10toast import ToastNotifier
                toaster = ToastNotifier()
                toaster.show_toast(
                    f"Quantum EDR — {alert.severity}",
                    f"{alert.title}\n{alert.description[:100]}",
                    duration=5,
                    threaded=False,
                )
            else:
                # Linux: libnotify via subprocess
                import subprocess
                icon = "dialog-error" if alert.severity == "HIGH" else "dialog-warning"
                subprocess.run(
                    ["notify-send", "-u", "critical" if alert.severity == "HIGH" else "normal",
                     "-i", icon, f"Quantum EDR — {alert.severity}", alert.title],
                    timeout=3, capture_output=True,
                )
        except Exception:
            pass  # Notifications are best-effort
