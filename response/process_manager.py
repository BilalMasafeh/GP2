"""
Process termination module. Terminates malicious processes by PID.
Uses psutil for cross-platform support; falls back to OS-level kill.
"""

from __future__ import annotations

import logging
import os
import platform
import signal
import time
from typing import Dict, Optional

import psutil

log = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"


class ProcessManager:
    """Terminate processes and collect process metadata before killing."""

    def kill_process(self, pid: int, reason: str = "EDR policy") -> Dict:
        """
        Terminate a process by PID. Tries SIGTERM first, then SIGKILL.
        Returns action record.
        """
        result = {
            "action": "kill_process",
            "pid": pid,
            "reason": reason,
            "success": False,
            "process_info": {},
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        try:
            proc = psutil.Process(pid)
            # Capture metadata before termination
            try:
                result["process_info"] = {
                    "name": proc.name(),
                    "exe":  proc.exe(),
                    "cmdline": " ".join(proc.cmdline()),
                    "username": proc.username(),
                    "create_time": proc.create_time(),
                    "ppid": proc.ppid(),
                    "status": proc.status(),
                }
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            log.warning(f"[RESPONSE] Terminating PID {pid} ({result['process_info'].get('name', '?')}): {reason}")

            proc.terminate()
            time.sleep(0.5)

            if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
                proc.kill()
                log.warning(f"[RESPONSE] Force-killed PID {pid}")

            result["success"] = True
            log.info(f"[RESPONSE] PID {pid} terminated successfully")

        except psutil.NoSuchProcess:
            log.info(f"[RESPONSE] PID {pid} already terminated")
            result["success"] = True
            result["note"] = "Process already terminated"
        except psutil.AccessDenied as e:
            log.error(f"[RESPONSE] Access denied killing PID {pid}: {e}")
            result["error"] = str(e)
            result["success"] = self._os_kill_fallback(pid)
        except Exception as e:
            log.error(f"[RESPONSE] Kill failed for PID {pid}: {e}")
            result["error"] = str(e)

        return result

    def kill_by_name(self, process_name: str, reason: str = "EDR policy") -> Dict:
        """Kill all processes matching a name."""
        results = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                if proc.info["name"] and process_name.lower() in proc.info["name"].lower():
                    results.append(self.kill_process(proc.info["pid"], reason))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return {"action": "kill_by_name", "name": process_name, "results": results}

    def get_process_tree(self, pid: int) -> Dict:
        """Get full process tree for a PID (used by dashboard)."""
        try:
            proc = psutil.Process(pid)
            return {
                "pid": pid,
                "name": proc.name(),
                "children": [
                    {"pid": c.pid, "name": c.name()}
                    for c in proc.children(recursive=True)
                ],
            }
        except Exception:
            return {"pid": pid, "name": "unknown", "children": []}

    def _os_kill_fallback(self, pid: int) -> bool:
        """OS-level kill as last resort."""
        try:
            if IS_WINDOWS:
                os.system(f"taskkill /F /PID {pid} >nul 2>&1")
            else:
                os.kill(pid, signal.SIGKILL)
            return True
        except Exception as e:
            log.error(f"OS kill fallback failed: {e}")
            return False
