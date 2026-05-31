"""
Telemetry collector: reads Sysmon events from Windows Event Log
or from a JSON file stream (for cross-platform development/testing).
"""

from __future__ import annotations

import json
import logging
import platform
import queue
import threading
import time
from pathlib import Path
from typing import Callable, Dict, Generator, List, Optional

log = logging.getLogger(__name__)

IS_WINDOWS = platform.system() == "Windows"


class SysmonCollector:
    """
    Collects Sysmon events from:
    1. Windows Event Log (production — requires pywin32 on Windows)
    2. JSON file stream (development/testing on any platform)
    Delivers events via a thread-safe queue.
    """

    SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
    SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

    def __init__(
        self,
        on_event: Optional[Callable[[Dict], None]] = None,
        poll_interval: float = 1.0,
        file_source: Optional[Path] = None,
    ):
        self._on_event = on_event
        self._poll_interval = poll_interval
        self._file_source = file_source
        self._queue: queue.Queue[Dict] = queue.Queue(maxsize=10_000)
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_record_id: int = 0

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._collect_loop, daemon=True, name="SysmonCollector")
        self._thread.start()
        log.info(f"Telemetry collector started (source={'file' if self._file_source else 'winlog'})")

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)

    def get_events(self, max_events: int = 100) -> List[Dict]:
        """Drain up to max_events from the queue (non-blocking)."""
        events = []
        for _ in range(max_events):
            try:
                events.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return events

    # ------------------------------------------------------------------
    # Collection loop
    # ------------------------------------------------------------------

    def _collect_loop(self):
        if self._file_source:
            self._collect_from_file()
        elif IS_WINDOWS:
            self._collect_from_winlog()
        else:
            log.warning("Not on Windows and no file_source — generating synthetic events for testing")
            self._generate_synthetic()

    def _collect_from_winlog(self):
        """Windows Event Log subscription via pywin32."""
        try:
            import win32evtlog
            import win32evtlogutil
            import win32con

            hand = win32evtlog.OpenEventLog(None, self.SYSMON_CHANNEL)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

            while self._running:
                events = win32evtlog.ReadEventLog(hand, flags, 0)
                for evt in events:
                    if evt.RecordNumber <= self._last_record_id:
                        continue
                    self._last_record_id = evt.RecordNumber
                    doc = self._parse_winevt(evt)
                    if doc:
                        self._enqueue(doc)
                time.sleep(self._poll_interval)
        except Exception as e:
            log.error(f"WinLog collection failed: {e}")

    def _parse_winevt(self, evt) -> Optional[Dict]:
        """Convert a win32evtlog event to our standard dict format."""
        try:
            import win32evtlogutil
            msg = win32evtlogutil.SafeFormatMessage(evt, self.SYSMON_CHANNEL)
            doc = {
                "@timestamp": evt.TimeGenerated.Format(),
                "event_id": evt.EventID & 0xFFFF,
                "record_number": evt.RecordNumber,
                "source_name": evt.SourceName,
                "raw_message": msg,
                "event_type": "SysmonEvent",
            }
            # Parse key=value pairs from message
            for line in msg.split("\n"):
                if ":" in line:
                    k, _, v = line.partition(":")
                    k = k.strip().lower().replace(" ", "_")
                    doc[k] = v.strip()
            return doc
        except Exception as e:
            log.debug(f"Event parse failed: {e}")
            return None

    def _collect_from_file(self):
        """Tail a newline-delimited JSON file — useful for Logstash testing."""
        path = self._file_source
        if not path.exists():
            log.error(f"File source not found: {path}")
            return

        with open(path, "r") as fh:
            fh.seek(0, 2)  # seek to end (tail mode)
            while self._running:
                line = fh.readline()
                if line.strip():
                    try:
                        doc = json.loads(line)
                        self._enqueue(doc)
                    except json.JSONDecodeError:
                        pass
                else:
                    time.sleep(self._poll_interval)

    def _generate_synthetic(self):
        """Generate realistic synthetic Sysmon events for non-Windows testing."""
        import random
        event_templates = [
            {
                "event_type": "ProcessCreate",
                "process_image": "C:\\Windows\\System32\\powershell.exe",
                "command_line": "powershell.exe -EncodedCommand JABjAD0AbgBlAHcA",
                "parent_image": "C:\\Windows\\explorer.exe",
                "user": "DOMAIN\\User",
                "integrity_level": "Medium",
                "threat_indicator": "suspicious_powershell",
            },
            {
                "event_type": "NetworkConnect",
                "process_image": "C:\\Windows\\System32\\powershell.exe",
                "dest_ip": "198.51.100.42",
                "dest_port": 4444,
                "src_port": 49152,
                "network_protocol": "tcp",
            },
            {
                "event_type": "ProcessCreate",
                "process_image": "C:\\Windows\\System32\\notepad.exe",
                "command_line": "notepad.exe C:\\Users\\User\\document.txt",
                "parent_image": "C:\\Windows\\explorer.exe",
                "user": "DOMAIN\\User",
                "integrity_level": "Medium",
            },
            {
                "event_type": "FileCreate",
                "target_filename": "C:\\Users\\User\\AppData\\Local\\Temp\\payload.exe",
                "process_image": "C:\\Windows\\System32\\powershell.exe",
                "is_signed": "false",
                "threat_indicator": "executable_in_temp",
            },
            {
                "event_type": "RegistryValueSet",
                "registry_key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\malware",
                "registry_value": "C:\\malware.exe",
                "threat_indicator": "registry_persistence",
            },
        ]

        idx = 0
        while self._running:
            template = event_templates[idx % len(event_templates)]
            doc = {
                "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                **template,
                "_synthetic": True,
                "_id": f"syn-{int(time.time() * 1000)}-{idx}",
            }
            self._enqueue(doc)
            idx += 1
            time.sleep(random.uniform(0.5, 2.0))

    def _enqueue(self, doc: Dict):
        try:
            self._queue.put_nowait(doc)
            if self._on_event:
                self._on_event(doc)
        except queue.Full:
            log.warning("Event queue full — dropping oldest event")
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(doc)
            except Exception:
                pass
