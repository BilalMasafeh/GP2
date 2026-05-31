"""
Response executor: bridges the endpoint agent and the response engine.
Handles PQC-encrypted communication when sending results to a remote server.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Dict, Optional

log = logging.getLogger(__name__)


class ResponseExecutor:
    """
    Executes response actions and (optionally) reports results to a remote
    EDR server using PQC-encrypted communications.
    """

    def __init__(self, response_engine=None, pqc_session=None, server_url: Optional[str] = None):
        self._engine = response_engine
        self._pqc = pqc_session
        self._server_url = server_url
        self._action_log: list = []

    def execute_and_report(self, detection: Dict, event: Dict) -> Dict:
        """Execute local response and report to server if configured."""
        result = {"local_response": None, "server_report": None, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")}

        # Execute local response
        if self._engine:
            try:
                record = self._engine.respond(detection, event)
                result["local_response"] = record.to_dict()
                self._action_log.append(result["local_response"])
            except Exception as e:
                log.error(f"Local response failed: {e}")
                result["local_response"] = {"error": str(e)}

        # Report to server
        if self._server_url and self._pqc:
            result["server_report"] = self._report_to_server(
                detection, event, result["local_response"]
            )

        return result

    def _report_to_server(self, detection: Dict, event: Dict, response: Optional[Dict]) -> Dict:
        """Send detection + response data to remote EDR server via PQC channel."""
        try:
            import urllib.request
            payload = json.dumps({
                "detection": detection,
                "event": event,
                "response": response,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }).encode()

            # Encrypt with PQC session key
            encrypted = self._pqc.encrypt(payload)
            signature = self._pqc.sign(payload)

            import base64
            body = json.dumps({
                "data": encrypted,
                "signature": base64.b64encode(signature).decode(),
                "mode": self._pqc.mode,
            }).encode()

            req = urllib.request.Request(
                self._server_url,
                data=body,
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return {"success": True, "status": resp.status}
        except Exception as e:
            log.warning(f"Server report failed: {e}")
            return {"success": False, "error": str(e)}

    def get_action_log(self) -> list:
        return list(self._action_log)
