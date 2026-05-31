"""Tests for the response engine and process manager."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
import psutil
import os


class TestProcessManager:
    def test_get_process_tree(self):
        from response.process_manager import ProcessManager
        mgr = ProcessManager()
        pid = os.getpid()
        tree = mgr.get_process_tree(pid)
        assert tree["pid"] == pid
        assert "children" in tree

    def test_kill_nonexistent_pid(self):
        from response.process_manager import ProcessManager
        mgr = ProcessManager()
        # PID 99999999 should not exist
        result = mgr.kill_process(99999999, reason="test")
        # Should succeed (process already gone) or fail gracefully
        assert "success" in result
        assert "action" in result

    def test_kill_by_name_empty(self):
        from response.process_manager import ProcessManager
        mgr = ProcessManager()
        result = mgr.kill_by_name("__nonexistent_process_xyz__")
        assert result["action"] == "kill_by_name"
        assert isinstance(result["results"], list)


class TestAlertNotifier:
    def test_notify_creates_alert(self):
        from response.alert_notifier import AlertNotifier
        notifier = AlertNotifier(desktop_notifications=False)
        alert = notifier.notify(
            severity="HIGH",
            title="Test Alert",
            description="Unit test alert",
            score=0.95,
            rf_score=0.90,
            qsvm_score=0.95,
        )
        assert alert.severity == "HIGH"
        assert alert.score == 0.95
        assert not alert.acknowledged

    def test_get_pending_drains_queue(self):
        from response.alert_notifier import AlertNotifier
        notifier = AlertNotifier(desktop_notifications=False)
        for i in range(5):
            notifier.notify("LOW", f"Alert {i}", "desc", score=0.1)

        pending = notifier.get_pending(max_alerts=10)
        assert len(pending) >= 5

    def test_acknowledge_alert(self):
        from response.alert_notifier import AlertNotifier
        notifier = AlertNotifier(desktop_notifications=False)
        alert = notifier.notify("MEDIUM", "Test", "desc", score=0.6)
        ok = notifier.acknowledge(alert.alert_id, "test_admin")
        assert ok is True

    def test_history_severity_filter(self):
        from response.alert_notifier import AlertNotifier
        notifier = AlertNotifier(desktop_notifications=False)
        notifier.notify("HIGH", "h", "d", score=0.9)
        notifier.notify("LOW", "l", "d", score=0.1)

        high_hist = notifier.get_history(severity="HIGH")
        assert all(a.severity == "HIGH" for a in high_hist)


class TestResponseEngine:
    def _make_engine(self, tmp_path):
        from response.response_engine import ResponseEngine
        import logging
        import io

        # Patch log path to tmp
        import response.response_engine as re_mod
        re_mod.RESPONSE_LOG = tmp_path / "response_log.jsonl"
        re_mod.RESPONSE_LOG.parent.mkdir(parents=True, exist_ok=True)

        return ResponseEngine(
            auto_kill_high=False,      # Don't actually kill during tests
            auto_quarantine_high=False,
            auto_block_network=False,
            require_admin_medium=True,
            desktop_notifications=False,
        )

    def test_low_severity_no_actions(self, tmp_path):
        engine = self._make_engine(tmp_path)
        detection = {"final_score": 0.2, "severity": "LOW", "rf_score": 0.2, "qsvm_score": 0.2, "quantum_used": False}
        event = {"process_image": "notepad.exe", "process_id": 1234}
        record = engine.respond(detection, event)
        assert record.severity == "LOW"
        assert "log_scan_record" in record.actions_taken

    def test_medium_severity_queues_approval(self, tmp_path):
        engine = self._make_engine(tmp_path)
        detection = {"final_score": 0.65, "severity": "MEDIUM", "rf_score": 0.65, "qsvm_score": 0.65, "quantum_used": False}
        event = {"process_image": "suspicious.exe", "process_id": 5678, "_id": "test-event-001"}
        engine.respond(detection, event)
        pending = engine.get_pending_approvals()
        assert len(pending) >= 1

    def test_response_log_written(self, tmp_path):
        import json
        engine = self._make_engine(tmp_path)
        detection = {"final_score": 0.3, "severity": "LOW", "rf_score": 0.3, "qsvm_score": 0.3, "quantum_used": False}
        event = {"process_image": "calc.exe"}
        engine.respond(detection, event)
        log_path = tmp_path / "response_log.jsonl"
        assert log_path.exists()
        lines = log_path.read_text().strip().split("\n")
        record = json.loads(lines[-1])
        assert record["severity"] == "LOW"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
