"""
Tests for pipeline/database.py — EDRDatabase.
All tests use a temporary on-disk SQLite file via the db_path parameter.
"""

import time
import pytest
from pathlib import Path


@pytest.fixture
def db(tmp_path):
    from pipeline.database import EDRDatabase
    return EDRDatabase(db_path=tmp_path / "test.db")


# ── Schema ────────────────────────────────────────────────────────────────────

class TestSchema:
    def test_db_file_created(self, tmp_path):
        from pipeline.database import EDRDatabase
        EDRDatabase(db_path=tmp_path / "test.db")
        assert (tmp_path / "test.db").exists()

    def test_tables_exist(self, db):
        with db._connect() as conn:
            tables = {
                r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        assert {"alerts", "response_actions", "quarantine", "settings_history"} <= tables


# ── log_alert ─────────────────────────────────────────────────────────────────

class TestLogAlert:
    def _alert(self, severity="HIGH", score=0.9):
        return {
            "timestamp": "2026-05-28T12:00:00Z",
            "process_name": "powershell.exe",
            "process_image": "C:\\Windows\\System32\\powershell.exe",
            "command_line": "powershell -enc abc",
            "event_type": "ProcessCreate",
            "severity": severity,
            "rf_score": score,
            "qsvm_score": score + 0.02,
            "score": score,
        }

    def test_returns_row_id(self, db):
        row_id = db.log_alert(self._alert())
        assert isinstance(row_id, int)
        assert row_id >= 1

    def test_row_is_retrievable(self, db):
        db.log_alert(self._alert())
        rows = db.get_alerts(limit=10)
        assert len(rows) == 1
        assert rows[0]["severity"] == "HIGH"

    def test_multiple_alerts(self, db):
        db.log_alert(self._alert("HIGH"))
        db.log_alert(self._alert("MEDIUM", 0.6))
        db.log_alert(self._alert("LOW", 0.1))
        assert len(db.get_alerts()) == 3

    def test_severity_filter(self, db):
        db.log_alert(self._alert("HIGH"))
        db.log_alert(self._alert("LOW", 0.1))
        high = db.get_alerts(severity_filter="HIGH")
        assert all(r["severity"] == "HIGH" for r in high)

    def test_limit(self, db):
        for _ in range(10):
            db.log_alert(self._alert())
        assert len(db.get_alerts(limit=3)) == 3

    def test_newest_first(self, db):
        db.log_alert(self._alert("LOW", 0.1))
        db.log_alert(self._alert("HIGH", 0.9))
        rows = db.get_alerts()
        assert rows[0]["severity"] == "HIGH"

    def test_empty_dict_does_not_crash(self, db):
        row_id = db.log_alert({})
        assert row_id is not None

    def test_process_info_fallback(self, db):
        db.log_alert({
            "severity": "MEDIUM",
            "process_info": {"name": "cmd.exe", "path": "C:\\cmd.exe"},
        })
        rows = db.get_alerts()
        assert rows[0]["process_name"] == "cmd.exe"


# ── log_response ──────────────────────────────────────────────────────────────

class TestLogResponse:
    def _record(self):
        return {
            "timestamp": "2026-05-28T12:00:00Z",
            "severity": "HIGH",
            "score": 0.9,
            "rf_score": 0.85,
            "qsvm_score": 0.92,
            "process_pid": 1234,
            "process_image": "evil.exe",
            "file_path": "C:\\evil.exe",
            "dest_ip": None,
            "actions_taken": ["kill_process", "quarantine_file"],
            "quantum_used": True,
        }

    def test_returns_row_id(self, db):
        row_id = db.log_response(self._record())
        assert isinstance(row_id, int)

    def test_action_type_from_first_action(self, db):
        db.log_response(self._record())
        rows = db.get_response_history()
        assert rows[0]["action_type"] == "kill_process"

    def test_model_used_rf_qsvm(self, db):
        db.log_response(self._record())
        rows = db.get_response_history()
        assert rows[0]["model_used"] == "RF+QSVM"

    def test_model_used_rf_only(self, db):
        rec = self._record()
        rec["quantum_used"] = False
        db.log_response(rec)
        rows = db.get_response_history()
        assert rows[0]["model_used"] == "RF_ONLY"

    def test_limit(self, db):
        for _ in range(5):
            db.log_response(self._record())
        assert len(db.get_response_history(limit=2)) == 2


# ── log_quarantine + mark_restored ───────────────────────────────────────────

class TestQuarantine:
    def _record(self, path="/tmp/evil.exe"):
        return {
            "timestamp": "2026-05-28T12:00:00Z",
            "original_path": path,
            "quarantine_path": f"/quarantine/{path.split('/')[-1]}.quarantined",
            "hashes": {"sha256": "abc123", "md5": "def456"},
            "score": 0.9,
        }

    def test_log_quarantine_returns_id(self, db):
        row_id = db.log_quarantine(self._record())
        assert isinstance(row_id, int)

    def test_file_appears_in_list(self, db):
        db.log_quarantine(self._record())
        entries = db.get_quarantine_list()
        assert len(entries) == 1
        assert entries[0]["original_path"] == "/tmp/evil.exe"

    def test_hash_stored(self, db):
        db.log_quarantine(self._record())
        entries = db.get_quarantine_list()
        assert entries[0]["file_hash"] == "abc123"

    def test_mark_restored_removes_from_active_list(self, db):
        rec = self._record()
        db.log_quarantine(rec)
        db.mark_quarantine_restored(rec["quarantine_path"])
        assert db.get_quarantine_list() == []

    def test_multiple_files(self, db):
        db.log_quarantine(self._record("/tmp/a.exe"))
        db.log_quarantine(self._record("/tmp/b.exe"))
        assert len(db.get_quarantine_list()) == 2

    def test_partial_restore(self, db):
        db.log_quarantine(self._record("/tmp/a.exe"))
        db.log_quarantine(self._record("/tmp/b.exe"))
        db.mark_quarantine_restored(self._record("/tmp/a.exe")["quarantine_path"])
        remaining = db.get_quarantine_list()
        assert len(remaining) == 1
        assert remaining[0]["original_path"] == "/tmp/b.exe"


# ── settings_history ─────────────────────────────────────────────────────────

class TestSettingsHistory:
    def test_log_setting_change(self, db):
        db.log_setting_change("high_threshold", 0.80, 0.75, "admin")
        with db._connect() as conn:
            rows = conn.execute("SELECT * FROM settings_history").fetchall()
        assert len(rows) == 1
        assert rows[0]["setting_name"] == "high_threshold"
        assert rows[0]["old_value"] == "0.8"
        assert rows[0]["new_value"] == "0.75"
        assert rows[0]["changed_by"] == "admin"

    def test_none_values_stored_as_null(self, db):
        db.log_setting_change("key", None, "new")
        with db._connect() as conn:
            row = conn.execute("SELECT * FROM settings_history").fetchone()
        assert row["old_value"] is None


# ── get_dashboard_stats ───────────────────────────────────────────────────────

class TestDashboardStats:
    def test_empty_db_returns_zeros(self, db):
        stats = db.get_dashboard_stats()
        assert stats["total_events"] == 0
        assert stats["high_alerts"] == 0
        assert stats["medium_alerts"] == 0
        assert stats["low_alerts"] == 0

    def test_counts_after_inserts(self, db):
        for sev, score in [("HIGH", 0.9), ("HIGH", 0.85), ("MEDIUM", 0.6), ("LOW", 0.1)]:
            db.log_alert({"severity": sev, "score": score})
        stats = db.get_dashboard_stats()
        assert stats["total_events"] == 4
        assert stats["high_alerts"] == 2
        assert stats["medium_alerts"] == 1
        assert stats["low_alerts"] == 1

    def test_avg_recent_score_is_float(self, db):
        db.log_alert({"severity": "HIGH", "score": 0.9})
        stats = db.get_dashboard_stats()
        assert isinstance(stats["avg_recent_score"], float)
        assert 0.0 <= stats["avg_recent_score"] <= 1.0


# ── get_db singleton ─────────────────────────────────────────────────────────

class TestGetDb:
    def test_singleton_returns_same_instance(self):
        from pipeline.database import get_db
        assert get_db() is get_db()

    def test_singleton_is_edrdatabase(self):
        from pipeline.database import get_db, EDRDatabase
        assert isinstance(get_db(), EDRDatabase)
