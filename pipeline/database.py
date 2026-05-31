"""
EDR SQLite database — structured persistence alongside JSONL backup files.
Uses Python's built-in sqlite3; no ORM.

Tables:
  alerts           — every detection event with ML scores
  response_actions — automated and manual response actions
  quarantine       — files moved to quarantine
  settings_history — audit trail of settings changes
"""

import sqlite3
import logging
import time
from pathlib import Path
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_DEFAULT_DB_PATH = Path(__file__).parent.parent / "data" / "edr_database.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT    NOT NULL,
    process_name  TEXT,
    process_image TEXT,
    command_line  TEXT,
    event_type    TEXT,
    severity      TEXT    NOT NULL,
    rf_score      REAL,
    qsvm_score    REAL,
    final_score   REAL,
    status        TEXT    DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS response_actions (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id         INTEGER,
    timestamp        TEXT    NOT NULL,
    action_type      TEXT    NOT NULL,
    target           TEXT,
    result           TEXT,
    confidence_score REAL,
    model_used       TEXT
);

CREATE TABLE IF NOT EXISTS quarantine (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id       INTEGER,
    original_path  TEXT    NOT NULL,
    quarantine_path TEXT,
    file_hash      TEXT,
    quarantine_time TEXT   NOT NULL,
    restored        INTEGER DEFAULT 0,
    restore_time    TEXT
);

CREATE TABLE IF NOT EXISTS settings_history (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT NOT NULL,
    setting_name TEXT NOT NULL,
    old_value    TEXT,
    new_value    TEXT,
    changed_by   TEXT DEFAULT 'system'
);
"""


class EDRDatabase:
    """
    Thin SQLite wrapper for EDR persistence.
    Opens a fresh connection per operation — safe for multi-threaded callers.
    WAL journal mode allows concurrent reads while a write is in progress.
    """

    def __init__(self, db_path: Optional[Path] = None):
        self._db_path = db_path or _DEFAULT_DB_PATH
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    # ── Connection ────────────────────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self):
        try:
            with self._connect() as conn:
                conn.executescript(_SCHEMA)
        except Exception as e:
            log.error(f"[DB] Schema init failed: {e}")

    # ── Write ─────────────────────────────────────────────────────────────────

    def log_alert(self, alert_dict: Dict) -> Optional[int]:
        """Insert an alert; returns the new row id."""
        try:
            proc = alert_dict.get("process_info", {})
            with self._connect() as conn:
                cur = conn.execute(
                    """INSERT INTO alerts
                       (timestamp, process_name, process_image, command_line,
                        event_type, severity, rf_score, qsvm_score, final_score, status)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (
                        alert_dict.get("timestamp") or _now(),
                        alert_dict.get("process_name") or proc.get("name", ""),
                        alert_dict.get("process_image") or proc.get("path", ""),
                        alert_dict.get("command_line") or proc.get("cmd", ""),
                        alert_dict.get("event_type", ""),
                        alert_dict.get("severity", "LOW"),
                        float(alert_dict.get("rf_score", 0.0) or 0.0),
                        float(alert_dict.get("qsvm_score", 0.0) or 0.0),
                        float(alert_dict.get("score") or alert_dict.get("final_score", 0.0) or 0.0),
                        "active",
                    ),
                )
                return cur.lastrowid
        except Exception as e:
            log.error(f"[DB] log_alert failed: {e}")
            return None

    def log_response(self, record_dict: Dict) -> Optional[int]:
        """Insert a ResponseRecord dict into response_actions."""
        try:
            actions = record_dict.get("actions_taken", [])
            action_type = actions[0] if actions else "unknown"
            target = (
                record_dict.get("file_path")
                or record_dict.get("dest_ip")
                or str(record_dict.get("process_pid", ""))
                or ""
            )
            with self._connect() as conn:
                cur = conn.execute(
                    """INSERT INTO response_actions
                       (alert_id, timestamp, action_type, target, result,
                        confidence_score, model_used)
                       VALUES (?,?,?,?,?,?,?)""",
                    (
                        None,
                        record_dict.get("timestamp") or _now(),
                        action_type,
                        target,
                        "success" if record_dict.get("severity") in ("HIGH", "MEDIUM") else "logged",
                        float(record_dict.get("score", 0.0) or 0.0),
                        "RF+QSVM" if record_dict.get("quantum_used") else "RF_ONLY",
                    ),
                )
                return cur.lastrowid
        except Exception as e:
            log.error(f"[DB] log_response failed: {e}")
            return None

    def log_quarantine(self, quarantine_dict: Dict) -> Optional[int]:
        """Insert a FileQuarantine record dict into quarantine."""
        try:
            hashes = quarantine_dict.get("hashes", {})
            file_hash = hashes.get("sha256") or hashes.get("md5", "")
            with self._connect() as conn:
                cur = conn.execute(
                    """INSERT INTO quarantine
                       (alert_id, original_path, quarantine_path,
                        file_hash, quarantine_time, restored)
                       VALUES (?,?,?,?,?,?)""",
                    (
                        None,
                        quarantine_dict.get("original_path", ""),
                        quarantine_dict.get("quarantine_path", ""),
                        file_hash,
                        quarantine_dict.get("timestamp") or _now(),
                        0,
                    ),
                )
                return cur.lastrowid
        except Exception as e:
            log.error(f"[DB] log_quarantine failed: {e}")
            return None

    def mark_quarantine_restored(self, quarantine_path: str):
        """Set restored=1 and record restore_time for a quarantine entry."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE quarantine SET restored=1, restore_time=? WHERE quarantine_path=?",
                    (_now(), quarantine_path),
                )
        except Exception as e:
            log.error(f"[DB] mark_quarantine_restored failed: {e}")

    def log_setting_change(
        self, name: str, old_val, new_val, changed_by: str = "system"
    ):
        """Append a row to settings_history."""
        try:
            with self._connect() as conn:
                conn.execute(
                    """INSERT INTO settings_history
                       (timestamp, setting_name, old_value, new_value, changed_by)
                       VALUES (?,?,?,?,?)""",
                    (
                        _now(),
                        name,
                        str(old_val) if old_val is not None else None,
                        str(new_val) if new_val is not None else None,
                        changed_by,
                    ),
                )
        except Exception as e:
            log.error(f"[DB] log_setting_change failed: {e}")

    # ── Read ──────────────────────────────────────────────────────────────────

    def get_alerts(
        self,
        limit: int = 100,
        severity_filter: Optional[str] = None,
        since: Optional[str] = None,
    ) -> List[Dict]:
        """Return alerts as list of dicts, newest first."""
        try:
            clauses, params = [], []
            if severity_filter:
                clauses.append("severity = ?")
                params.append(severity_filter.upper())
            if since:
                clauses.append("timestamp >= ?")
                params.append(since)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(limit)
            with self._connect() as conn:
                rows = conn.execute(
                    f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?",
                    params,
                ).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            log.error(f"[DB] get_alerts failed: {e}")
            return []

    def get_response_history(self, limit: int = 100) -> List[Dict]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM response_actions ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            log.error(f"[DB] get_response_history failed: {e}")
            return []

    def get_quarantine_list(self) -> List[Dict]:
        """Return active (non-restored) quarantine entries."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM quarantine WHERE restored=0 ORDER BY id DESC",
                ).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            log.error(f"[DB] get_quarantine_list failed: {e}")
            return []

    def get_dashboard_stats(self) -> Dict:
        """Aggregate counts for the stats cards."""
        try:
            with self._connect() as conn:
                total  = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                high   = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='HIGH'").fetchone()[0]
                medium = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='MEDIUM'").fetchone()[0]
                low    = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='LOW'").fetchone()[0]
                score_row = conn.execute(
                    "SELECT AVG(final_score) FROM ("
                    "  SELECT final_score FROM alerts ORDER BY id DESC LIMIT 20)"
                ).fetchone()
            return {
                "total_events":    int(total),
                "high_alerts":     int(high),
                "medium_alerts":   int(medium),
                "low_alerts":      int(low),
                "avg_recent_score": round(float(score_row[0] or 0.0), 4),
            }
        except Exception as e:
            log.error(f"[DB] get_dashboard_stats failed: {e}")
            return {"total_events": 0, "high_alerts": 0, "medium_alerts": 0,
                    "low_alerts": 0, "avg_recent_score": 0.0}


# ── Module-level singleton ────────────────────────────────────────────────────

_db_instance: Optional[EDRDatabase] = None


def get_db() -> EDRDatabase:
    """Return the shared EDRDatabase instance, creating it on first call."""
    global _db_instance
    if _db_instance is None:
        _db_instance = EDRDatabase()
    return _db_instance


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
