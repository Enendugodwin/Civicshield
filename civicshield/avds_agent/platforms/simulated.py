"""Deterministic simulated platform for demos and tests.

Same protocol/verification path as real platforms; only inventory, software
and service effects are synthetic. Failure hooks let tests exercise failed
activation and rollback.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List

from .base import BasePlatform


class SimulatedPlatform(BasePlatform):
    def __init__(self, os_name: str = "linux", arch: str = "x86_64",
                 hostname: str = "sim-host-01", os_version: str | None = None):
        super().__init__(hostname)
        self.os_name = os_name
        self.arch = arch
        self._os_version = os_version or (
            "Ubuntu 24.04 LTS" if os_name == "linux" else "Windows Server 2022"
        )
        self.restarts = 0
        self.uninstalled = False

    def os_version(self) -> str:
        return self._os_version

    def collect_inventory(self) -> Dict[str, Any]:
        return {
            "hostname": self.hostname,
            "os": self.os_name,
            "os_name": self.os_name,
            "os_version": self._os_version,
            "arch": self.arch,
            "cpu_count": 2,
            "memory_bytes": 4 * 1024 ** 3,
            "uptime_seconds": self.uptime_seconds(),
            "kernel": "simulated",
            "simulated": True,
        }

    def collect_software(self) -> List[Dict[str, str]]:
        return [
            {"name": "openssl", "version": "3.0.13", "ecosystem": "deb" if self.os_name == "linux" else "windows"},
            {"name": "openssh-server", "version": "9.6p1", "ecosystem": "deb" if self.os_name == "linux" else "windows"},
            {"name": "nginx", "version": "1.24.0", "ecosystem": "deb" if self.os_name == "linux" else "windows"},
            {"name": "python-requests", "version": "2.31.0", "ecosystem": "pypi"},
        ]

    def collect_evidence(self, quick: bool = False, exposure: str | None = None) -> Dict[str, Any]:
        """Deterministic CivicShield evidence with realistic control gaps."""
        ev = super().collect_evidence(quick=quick, exposure=exposure)
        ev.update({
            "owner": "sim-ops-team",
            "os": {"name": self._os_version,
                   "supported": not any(old in self._os_version for old in ("20.04", "2016", "2012"))},
            "patch": {"last_applied": "2020-01-01T00:00:00+00:00", "max_age_days": 30},
            "network": {"remote_admin_exposed": True, "zone": exposure or "wan"},
            "firewall": {"ingress": "0.0.0.0/0"},
            "services": {"unnecessary": ["telnet"]},
            "identity": {
                "privileged_accounts": [{"name": "admin", "mfa": False,
                                         "last_login": "2020-01-01T00:00:00+00:00",
                                         "max_idle_days": 90}],
                "admin_count": 6, "max_admins": 3,
                "shared_admin_accounts": ["administrator"],
                "least_privilege_enforced": False,
            },
            "endpoint": {"edr_installed": False, "logging_enabled": False,
                         "monitoring_coverage": 0.2, "baseline_verified": False},
            "backup": {
                "last_success": "2020-01-01T00:00:00+00:00", "max_age_days": 7,
                "immutable_backup": False, "last_recovery_test": None,
                "max_test_age_days": 90, "backups_required": True,
                "backup_target": "", "recovery_procedure": "",
            },
            "criticality": "high",
        })
        return ev

    def run_shell_command(self, command: str, timeout_seconds: int = 30) -> Dict[str, Any]:
        return {
            "command": command,
            "exit_code": 0,
            "stdout": "[simulated platform] command acknowledged; no host command executed.\n",
            "stderr": "",
            "truncated": False,
            "duration_ms": 1,
            "cwd": "/simulated",
            "timed_out": False,
            "simulated": True,
        }

    def collect_security_events(self, limit: int = 100,
                                state: dict | None = None) -> tuple[list, dict]:
        return [], (state or {})

    def run_yara_scan(self, rules, paths=None, max_files=1000, max_bytes=2_000_000):
        return {"scanned": 0, "matches": [], "errors": [], "rules": len(rules or []),
                "paths": paths or [], "truncated": False, "engine": "yara-lite", "simulated": True}

    def list_firewall_rules(self):
        return {"supported": True, "engine": "simulated", "policy": {"INPUT": "ACCEPT", "OUTPUT": "ACCEPT"},
                "rules": [], "collected_at": time.time(), "simulated": True}

    def apply_response_action(self, action: str, target: str, params=None):
        return {"ok": True, "action": action, "target": target, "params": params or {},
                "simulated": True, "logs": [{"cmd": f"{action} {target}", "rc": 0}]}

    def restart_service(self) -> Dict[str, Any]:
        self.restarts += 1
        return {"restarted": True, "mode": "simulated-restart", "restarts": self.restarts}

    def uninstall_service(self) -> Dict[str, Any]:
        self.uninstalled = True
        return {"uninstalled": True, "mode": "simulated-uninstall"}
