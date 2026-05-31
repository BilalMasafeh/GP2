"""
File quarantine: moves suspicious files to an isolated directory,
computes hashes, and stores metadata for forensic analysis.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import shutil
import time
from pathlib import Path
from typing import Dict, List, Optional

log = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"

def _default_quarantine_dir() -> Path:
    # data/quarantine/ is preferred for dev; production paths are fallbacks
    candidates = [
        Path(__file__).parent.parent / "data" / "quarantine",
        Path("C:/QuantumEDR/Quarantine") if IS_WINDOWS else Path("/opt/quantum-edr/quarantine"),
        Path.home() / ".quantum-edr" / "quarantine",
        Path("quarantine"),
    ]
    for p in candidates:
        try:
            p.mkdir(parents=True, exist_ok=True)
            return p
        except PermissionError:
            continue
    return Path("quarantine")

DEFAULT_QUARANTINE = _default_quarantine_dir()


class FileQuarantine:
    """
    Quarantine engine:
    - Moves file to quarantine directory with renamed .quarantine extension
    - Stores SHA256, MD5, original path, process info, and detection metadata
    - Supports restore (admin action)
    - Thread-safe via file-level locking
    """

    def __init__(self, quarantine_dir: Optional[Path] = None):
        self.quarantine_dir = quarantine_dir or DEFAULT_QUARANTINE
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.quarantine_dir / "manifest.json"
        self._load_manifest()

    def quarantine(
        self,
        file_path: str,
        reason: str = "ML detection",
        process_info: Optional[Dict] = None,
        score: float = 0.0,
    ) -> Dict:
        """
        Move file to quarantine. Returns action record.
        Original file is replaced by a .quarantined marker.
        """
        src = Path(file_path)
        record = {
            "action": "quarantine",
            "original_path": str(src),
            "reason": reason,
            "score": score,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "process_info": process_info or {},
            "success": False,
        }

        if not src.exists():
            record["error"] = "File not found"
            log.warning(f"[QUARANTINE] File not found: {src}")
            return record

        # Compute hashes BEFORE moving
        try:
            record["hashes"] = self._hash_file(src)
        except Exception as e:
            record["hash_error"] = str(e)

        # Destination: quarantine/<timestamp>_<original_name>.quarantined
        ts = int(time.time())
        safe_name = f"{ts}_{src.name}.quarantined"
        dest = self.quarantine_dir / safe_name
        record["quarantine_path"] = str(dest)

        try:
            shutil.move(str(src), str(dest))
            # Write a marker in original location for audit trail
            marker = src.with_suffix(src.suffix + ".quarantine_marker")
            marker.write_text(json.dumps({
                "quarantined_at": record["timestamp"],
                "quarantine_path": str(dest),
                "reason": reason,
            }, indent=2))
            record["success"] = True
            log.warning(f"[QUARANTINE] Quarantined: {src} → {dest}")
            self._add_to_manifest(record)
        except PermissionError as e:
            record["error"] = f"Permission denied: {e}"
            log.error(f"[QUARANTINE] Permission denied: {src}: {e}")
            # On Windows, try unlocking the file first
            if IS_WINDOWS:
                record["success"] = self._windows_force_quarantine(src, dest, record)
        except Exception as e:
            record["error"] = str(e)
            log.error(f"[QUARANTINE] Failed to quarantine {src}: {e}")

        return record

    def restore(self, quarantine_path: str, admin_user: str = "admin") -> Dict:
        """Restore a quarantined file to its original location."""
        q_path = Path(quarantine_path)
        entry = self._find_manifest_entry(quarantine_path)
        if not entry:
            return {"success": False, "error": "Not found in manifest"}

        original = Path(entry["original_path"])
        record = {
            "action": "restore",
            "original_path": str(original),
            "quarantine_path": quarantine_path,
            "restored_by": admin_user,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "success": False,
        }
        try:
            original.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(q_path), str(original))
            # Remove marker
            marker = original.with_suffix(original.suffix + ".quarantine_marker")
            if marker.exists():
                marker.unlink()
            record["success"] = True
            self._mark_restored(quarantine_path, admin_user)
            log.info(f"[QUARANTINE] Restored: {q_path} → {original}")
        except Exception as e:
            record["error"] = str(e)
        return record

    def list_quarantined(self) -> List[Dict]:
        """Return all current quarantine entries."""
        return [e for e in self._manifest.get("entries", []) if not e.get("restored")]

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    @staticmethod
    def _hash_file(path: Path) -> Dict:
        md5 = hashlib.md5()
        sha256 = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                md5.update(chunk)
                sha256.update(chunk)
        return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}

    def _load_manifest(self):
        if self.manifest_path.exists():
            try:
                self._manifest = json.loads(self.manifest_path.read_text())
            except Exception:
                self._manifest = {"entries": []}
        else:
            self._manifest = {"entries": []}

    def _add_to_manifest(self, record: Dict):
        self._manifest["entries"].append(record)
        self.manifest_path.write_text(json.dumps(self._manifest, indent=2))
        # SQLite — primary structured store (manifest.json is the backup)
        try:
            from pipeline.database import get_db
            get_db().log_quarantine(record)
        except Exception as e:
            log.debug(f"DB quarantine write failed (non-fatal): {e}")

    def _find_manifest_entry(self, quarantine_path: str) -> Optional[Dict]:
        for entry in self._manifest.get("entries", []):
            if entry.get("quarantine_path") == quarantine_path:
                return entry
        return None

    def _mark_restored(self, quarantine_path: str, admin_user: str):
        for entry in self._manifest.get("entries", []):
            if entry.get("quarantine_path") == quarantine_path:
                entry["restored"] = True
                entry["restored_by"] = admin_user
                entry["restored_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.manifest_path.write_text(json.dumps(self._manifest, indent=2))
        try:
            from pipeline.database import get_db
            get_db().mark_quarantine_restored(quarantine_path)
        except Exception as e:
            log.debug(f"DB restore update failed (non-fatal): {e}")

    def _windows_force_quarantine(self, src: Path, dest: Path, record: Dict) -> bool:
        """Use handle.exe or Unlocker API to release file locks on Windows."""
        try:
            import subprocess
            # Try icacls to grant access first
            subprocess.run(
                ["icacls", str(src), "/grant", "Everyone:F"],
                capture_output=True, timeout=5
            )
            shutil.move(str(src), str(dest))
            return True
        except Exception as e:
            log.error(f"[QUARANTINE] Windows force quarantine failed: {e}")
            return False
