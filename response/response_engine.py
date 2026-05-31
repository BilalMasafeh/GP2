"""
Response Engine — main decision orchestrator.
Maps detection severity to automated enforcement actions.

HIGH  (>0.80): Kill process + quarantine file + block network + HIGH alert
MEDIUM(0.50-0.80): Quarantine file + MEDIUM alert + await admin
LOW   (<0.50): Log scan record only
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional

from .process_manager import ProcessManager
from .file_quarantine import FileQuarantine
from .network_isolator import NetworkIsolator
from .alert_notifier import AlertNotifier

log = logging.getLogger(__name__)

def _resolve_response_log() -> Path:
    import platform
    is_win = platform.system() == "Windows"
    # data/ is preferred for dev; production paths are fallbacks
    candidates = [
        Path(__file__).parent.parent / "data" / "logs" / "response_log.jsonl",
        Path("C:/QuantumEDR/logs/response_log.jsonl") if is_win else Path("/opt/quantum-edr/logs/response_log.jsonl"),
        Path.home() / ".quantum-edr" / "logs" / "response_log.jsonl",
        Path("logs/response_log.jsonl"),
    ]
    for p in candidates:
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            return p
        except PermissionError:
            continue
    return Path("response_log.jsonl")

RESPONSE_LOG = _resolve_response_log()


@dataclass
class ResponseRecord:
    timestamp: str
    severity: str
    score: float
    rf_score: float
    qsvm_score: float
    process_pid: Optional[int]
    process_image: Optional[str]
    file_path: Optional[str]
    dest_ip: Optional[str]
    actions_taken: List[str]
    actions_detail: List[Dict]
    quantum_used: bool

    def to_dict(self) -> Dict:
        return asdict(self)


class ResponseEngine:
    """
    Consumes DetectionResult objects and executes the appropriate response.
    Designed to be called from the main agent loop.
    """

    def __init__(
        self,
        high_threshold: float = 0.80,
        medium_threshold: float = 0.50,
        auto_kill_high: bool = True,
        auto_quarantine_high: bool = True,
        auto_block_network: bool = True,
        require_admin_medium: bool = True,
        desktop_notifications: bool = True,
    ):
        self.high_threshold = high_threshold
        self.medium_threshold = medium_threshold
        self.auto_kill_high = auto_kill_high
        self.auto_quarantine_high = auto_quarantine_high
        self.auto_block_network = auto_block_network
        self.require_admin_medium = require_admin_medium

        self._process_mgr = ProcessManager()
        self._quarantine = FileQuarantine()
        self._network = NetworkIsolator()
        self._notifier = AlertNotifier(desktop_notifications=desktop_notifications)

        self._pending_admin_approval: List[Dict] = []

    def respond(self, detection: Dict, event: Dict) -> ResponseRecord:
        """
        Execute response based on detection severity.

        detection: output of AdaptiveEnsemble.predict_single().to_dict()
        event: original Sysmon event dict
        """
        score = detection.get("final_score", 0.0)
        severity = detection.get("severity", "LOW")
        rf_score = detection.get("rf_score", 0.0)
        qsvm_score = detection.get("qsvm_score", 0.0)
        quantum_used = detection.get("quantum_used", False)

        pid = self._extract_pid(event)
        file_path = event.get("target_filename") or event.get("process_image")
        dest_ip = event.get("dest_ip")
        process_image = event.get("process_image", "")

        actions_taken: List[str] = []
        actions_detail: List[Dict] = []

        log.info(f"[RESPONSE] Severity={severity} Score={score:.3f} "
                 f"PID={pid} File={file_path} IP={dest_ip}")

        if severity == "HIGH":
            actions_taken, actions_detail = self._respond_high(
                pid, file_path, dest_ip, score, rf_score, qsvm_score,
                process_image, event
            )

        elif severity == "MEDIUM":
            actions_taken, actions_detail = self._respond_medium(
                pid, file_path, score, rf_score, qsvm_score, event
            )

        else:  # LOW
            actions_taken = ["log_scan_record"]
            log.info(f"[RESPONSE] LOW severity — logged only. Score={score:.3f}")

        record = ResponseRecord(
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            severity=severity,
            score=score,
            rf_score=rf_score,
            qsvm_score=qsvm_score,
            process_pid=pid,
            process_image=process_image,
            file_path=file_path,
            dest_ip=dest_ip,
            actions_taken=actions_taken,
            actions_detail=actions_detail,
            quantum_used=quantum_used,
        )

        self._write_response_log(record)
        return record

    # ------------------------------------------------------------------
    # HIGH severity
    # ------------------------------------------------------------------

    def _respond_high(
        self, pid, file_path, dest_ip, score, rf_score, qsvm_score, process_image, event
    ):
        actions_taken = []
        actions_detail = []

        # 1. Kill process
        if self.auto_kill_high and pid:
            result = self._process_mgr.kill_process(pid, reason=f"Quantum EDR HIGH ({score:.3f})")
            actions_detail.append(result)
            actions_taken.append("kill_process" if result["success"] else "kill_process_FAILED")

        # 2. Quarantine file
        if self.auto_quarantine_high and file_path:
            result = self._quarantine.quarantine(
                file_path,
                reason=f"HIGH severity detection (score={score:.3f})",
                process_info={"pid": pid, "image": process_image},
                score=score,
            )
            actions_detail.append(result)
            actions_taken.append("quarantine_file" if result["success"] else "quarantine_FAILED")

        # 3. Block network
        if self.auto_block_network and dest_ip:
            result = self._network.block_ip(dest_ip, direction="both")
            actions_detail.append(result)
            actions_taken.append("block_network" if result["success"] else "block_network_FAILED")

        # 4. Alert
        self._notifier.notify_high(
            title=f"HIGH THREAT DETECTED: {process_image or 'Unknown Process'}",
            description=(
                f"Score: {score:.3f} | RF: {rf_score:.3f} | QSVM: {qsvm_score:.3f}\n"
                f"PID: {pid} | File: {file_path} | IP: {dest_ip}\n"
                f"Actions: {', '.join(actions_taken)}"
            ),
            score=score, rf_score=rf_score, qsvm_score=qsvm_score,
            process_info=event,
            actions_taken=actions_taken,
        )
        actions_taken.append("sent_high_alert")
        return actions_taken, actions_detail

    # ------------------------------------------------------------------
    # MEDIUM severity
    # ------------------------------------------------------------------

    def _respond_medium(self, pid, file_path, score, rf_score, qsvm_score, event):
        actions_taken = []
        actions_detail = []

        # Quarantine file
        if file_path:
            result = self._quarantine.quarantine(
                file_path,
                reason=f"MEDIUM severity detection (score={score:.3f})",
                score=score,
            )
            actions_detail.append(result)
            actions_taken.append("quarantine_file" if result["success"] else "quarantine_FAILED")

        # Queue for admin decision
        if self.require_admin_medium:
            approval_item = {
                "event": event,
                "score": score,
                "pid": pid,
                "file_path": file_path,
                "pending_since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            self._pending_admin_approval.append(approval_item)
            actions_taken.append("awaiting_admin_decision")

        self._notifier.notify_medium(
            title=f"SUSPICIOUS ACTIVITY: {event.get('process_image', 'Unknown')}",
            description=(
                f"Score: {score:.3f} | RF: {rf_score:.3f} | QSVM: {qsvm_score:.3f}\n"
                f"File: {file_path}\nAdmin action required."
            ),
            score=score, rf_score=rf_score, qsvm_score=qsvm_score,
            process_info=event,
            actions_taken=actions_taken,
        )
        actions_taken.append("sent_medium_alert")
        return actions_taken, actions_detail

    def get_pending_approvals(self) -> List[Dict]:
        return list(self._pending_admin_approval)

    def admin_approve(self, event_id: str, action: str, admin_user: str = "admin") -> Dict:
        """Admin takes action on a MEDIUM-severity pending event."""
        for item in self._pending_admin_approval:
            if item["event"].get("_id") == event_id or item["event"].get("event_id") == event_id:
                self._pending_admin_approval.remove(item)
                if action == "kill":
                    pid = item.get("pid")
                    if pid:
                        return self._process_mgr.kill_process(pid, reason=f"Admin action by {admin_user}")
                elif action == "unquarantine":
                    q_path = item.get("file_path")
                    if q_path:
                        return self._quarantine.restore(q_path, admin_user)
                return {"action": action, "status": "executed", "admin": admin_user}
        return {"error": "Event not found in pending approvals"}

    def _extract_pid(self, event: Dict) -> Optional[int]:
        for key in ["process_id", "pid", "ProcessId"]:
            val = event.get(key)
            if val:
                try:
                    return int(val)
                except (ValueError, TypeError):
                    pass
        return None

    @staticmethod
    def _write_response_log(record: ResponseRecord):
        try:
            with open(RESPONSE_LOG, "a") as fh:
                fh.write(json.dumps(record.to_dict()) + "\n")
        except Exception as e:
            log.error(f"Response log write failed: {e}")
        # SQLite — primary structured store (JSONL is the backup)
        try:
            from pipeline.database import get_db
            get_db().log_response(record.to_dict())
        except Exception as e:
            log.debug(f"DB response write failed (non-fatal): {e}")
