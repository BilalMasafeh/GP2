"""
Network isolation via OS firewall rules.
Windows: netsh advfirewall / Windows Firewall API
Linux: iptables / ufw
"""

from __future__ import annotations

import logging
import platform
import subprocess
import time
from typing import Dict, List, Optional

log = logging.getLogger(__name__)
IS_WINDOWS = platform.system() == "Windows"


class NetworkIsolator:
    """Block/unblock network connections for specific IPs, ports, or PIDs."""

    RULE_PREFIX = "QuantumEDR"

    def block_ip(self, ip: str, direction: str = "both", reason: str = "EDR") -> Dict:
        """Block all traffic to/from an IP address."""
        rule_name = f"{self.RULE_PREFIX}_block_{ip.replace('.', '_')}"
        result = {
            "action": "block_ip",
            "ip": ip,
            "direction": direction,
            "rule_name": rule_name,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "success": False,
        }

        if IS_WINDOWS:
            result["success"] = self._win_block_ip(ip, rule_name, direction)
        else:
            result["success"] = self._linux_block_ip(ip, direction)

        log.warning(f"[NETWORK] Blocked IP {ip}: {'success' if result['success'] else 'FAILED'}")
        return result

    def block_port(self, port: int, protocol: str = "TCP", direction: str = "out") -> Dict:
        rule_name = f"{self.RULE_PREFIX}_block_port_{port}_{protocol}"
        result = {
            "action": "block_port",
            "port": port,
            "protocol": protocol,
            "rule_name": rule_name,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "success": False,
        }

        if IS_WINDOWS:
            result["success"] = self._win_block_port(port, protocol, rule_name, direction)
        else:
            result["success"] = self._linux_block_port(port, protocol, direction)

        return result

    def unblock_ip(self, ip: str) -> Dict:
        rule_name = f"{self.RULE_PREFIX}_block_{ip.replace('.', '_')}"
        result = {
            "action": "unblock_ip",
            "ip": ip,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "success": False,
        }
        if IS_WINDOWS:
            result["success"] = self._win_delete_rule(rule_name)
        else:
            result["success"] = self._linux_unblock_ip(ip)
        log.info(f"[NETWORK] Unblocked IP {ip}")
        return result

    def unblock_all_edr_rules(self) -> Dict:
        """Remove ALL rules created by this EDR (clean uninstall / admin reset)."""
        result = {"action": "unblock_all", "success": False}
        if IS_WINDOWS:
            cmd = f'netsh advfirewall firewall delete rule name="{self.RULE_PREFIX}*"'
            result["success"] = self._run_cmd(cmd)
        else:
            # Remove iptables rules with comment matching our prefix
            self._run_cmd(
                f"iptables -D OUTPUT -m comment --comment '{self.RULE_PREFIX}' -j DROP 2>/dev/null || true"
            )
            result["success"] = True
        return result

    def list_active_rules(self) -> List[str]:
        """List all active EDR firewall rules."""
        if IS_WINDOWS:
            out = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule",
                 f"name={self.RULE_PREFIX}", "verbose"],
                capture_output=True, text=True, timeout=10
            )
            return [l for l in out.stdout.splitlines() if self.RULE_PREFIX in l]
        else:
            out = subprocess.run(
                ["iptables", "-L", "-n", "--line-numbers"],
                capture_output=True, text=True, timeout=10
            )
            return [l for l in out.stdout.splitlines() if self.RULE_PREFIX in l]

    # ------------------------------------------------------------------
    # Windows
    # ------------------------------------------------------------------

    def _win_block_ip(self, ip: str, rule_name: str, direction: str) -> bool:
        dirs = {"both": ["in", "out"], "in": ["in"], "out": ["out"]}.get(direction, ["out"])
        success = True
        for d in dirs:
            cmd = (
                f'netsh advfirewall firewall add rule '
                f'name="{rule_name}_{d}" '
                f'dir={d} action=block '
                f'remoteip={ip} '
                f'description="Blocked by Quantum EDR"'
            )
            success = success and self._run_cmd(cmd)
        return success

    def _win_block_port(self, port: int, protocol: str, rule_name: str, direction: str) -> bool:
        cmd = (
            f'netsh advfirewall firewall add rule '
            f'name="{rule_name}" '
            f'dir={direction} action=block '
            f'protocol={protocol} '
            f'localport={port} '
            f'description="Blocked by Quantum EDR"'
        )
        return self._run_cmd(cmd)

    def _win_delete_rule(self, rule_name: str) -> bool:
        cmd = f'netsh advfirewall firewall delete rule name="{rule_name}"'
        return self._run_cmd(cmd)

    # ------------------------------------------------------------------
    # Linux
    # ------------------------------------------------------------------

    def _linux_block_ip(self, ip: str, direction: str) -> bool:
        chains = {"both": ["INPUT", "OUTPUT"], "in": ["INPUT"], "out": ["OUTPUT"]}.get(direction, ["OUTPUT"])
        success = True
        for chain in chains:
            if chain == "INPUT":
                rule = f"iptables -I INPUT -s {ip} -m comment --comment '{self.RULE_PREFIX}' -j DROP"
            else:
                rule = f"iptables -I OUTPUT -d {ip} -m comment --comment '{self.RULE_PREFIX}' -j DROP"
            success = success and self._run_cmd(rule)
        return success

    def _linux_block_port(self, port: int, protocol: str, direction: str) -> bool:
        chain = "OUTPUT" if direction == "out" else "INPUT"
        flag = "--dport" if direction == "out" else "--dport"
        cmd = (
            f"iptables -I {chain} -p {protocol.lower()} {flag} {port} "
            f"-m comment --comment '{self.RULE_PREFIX}' -j DROP"
        )
        return self._run_cmd(cmd)

    def _linux_unblock_ip(self, ip: str) -> bool:
        cmds = [
            f"iptables -D INPUT -s {ip} -m comment --comment '{self.RULE_PREFIX}' -j DROP",
            f"iptables -D OUTPUT -d {ip} -m comment --comment '{self.RULE_PREFIX}' -j DROP",
        ]
        return all(self._run_cmd(c) for c in cmds)

    # ------------------------------------------------------------------
    # Shared
    # ------------------------------------------------------------------

    @staticmethod
    def _run_cmd(cmd: str) -> bool:
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=15
            )
            if result.returncode != 0:
                log.warning(f"[NETWORK] Command failed (rc={result.returncode}): {cmd}\n{result.stderr}")
                return False
            return True
        except subprocess.TimeoutExpired:
            log.error(f"[NETWORK] Command timed out: {cmd}")
            return False
        except Exception as e:
            log.error(f"[NETWORK] Command error: {e}")
            return False
