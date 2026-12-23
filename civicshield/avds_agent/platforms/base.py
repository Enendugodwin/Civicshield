"""Platform abstraction and narrowly privileged helper contract.

The agent core runs with a restricted service account. Read-only inventory
uses the base platform interface; approved enforcement, service restart and
uninstall go through the PrivilegedHelper interface, which accepts only the
allowlisted action identifiers from spec.ENFORCEMENT_ACTIONS.
"""
from __future__ import annotations

import platform as _platform
import time
from typing import Any, Dict, List


class BasePlatform:
    os_name = "linux"
    arch = "x86_64"

    def __init__(self, hostname: str | None = None):
        self.hostname = hostname or _platform.node() or "unknown-host"
        self._started = time.time()

    def os_version(self) -> str:
        return _platform.release()

    def uptime_seconds(self) -> int:
        return max(0, int(time.time() - self._started))

    def collect_inventory(self) -> Dict[str, Any]:
        raise NotImplementedError

    def collect_software(self) -> List[Dict[str, str]]:
        raise NotImplementedError

    def collect_network(self) -> Dict[str, Any]:
        """Read-only primary IP/MAC and interface summary (best effort)."""
        return {}

    def collect_evidence(self, quick: bool = False, exposure: str | None = None) -> Dict[str, Any]:
        """Read-only evidence shaped for CivicShield baseline_guard/vuln_intel.

        Unknown controls stay absent -> CivicShield reports UNKNOWN rather than
        inventing PASS/FAIL. Optional operator-declared exposure is recorded as
        a declaration, mirroring the standalone collector.
        """
        from ..spec import AGENT_VERSION
        inv = self.collect_inventory()
        evidence: Dict[str, Any] = {
            "collector": {
                "source": "avds-agent",
                "version": AGENT_VERSION,
                "collected_at": time.time(),
                "hostname": self.hostname,
                "platform": f"{self.os_name}/{self.arch}",
            },
            "hostname": self.hostname,
            "os": {"name": inv.get("os_version") or self.os_version()},
        }
        if not quick:
            sw = self.collect_software()
            if sw:
                evidence["software"] = sw[:2000]
        try:
            net = self.collect_network()
            if isinstance(net, dict) and net:
                existing = evidence.get("network") if isinstance(evidence.get("network"), dict) else {}
                evidence["network"] = {**existing, **net}
        except Exception:  # noqa: BLE001 - network discovery is best effort
            pass
        if exposure:
            evidence.setdefault("network", {})
            evidence["network"]["remote_admin_exposed"] = exposure in ("wan", "internet")
            evidence["network"]["zone"] = exposure
        return evidence

    def run_shell_command(self, command: str, timeout_seconds: int = 30) -> Dict[str, Any]:
        """Execute one admin-approved command and return bounded output."""
        import os
        import subprocess
        import time as _time
        started = _time.time()
        args = (["cmd.exe", "/d", "/s", "/c", command] if self.os_name == "windows"
                else ["/bin/sh", "-lc", command])
        limit = 64000
        try:
            proc = subprocess.run(args, capture_output=True, text=True,
                                  timeout=max(1, min(int(timeout_seconds), 60)), check=False)
            out = proc.stdout or ""
            err = proc.stderr or ""
            return {
                "command": command,
                "exit_code": proc.returncode,
                "stdout": out[:limit],
                "stderr": err[:limit],
                "truncated": len(out) > limit or len(err) > limit,
                "duration_ms": int((_time.time() - started) * 1000),
                "cwd": os.getcwd(),
                "timed_out": False,
            }
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return {
                "command": command,
                "exit_code": 124,
                "stdout": out[:limit],
                "stderr": (err + f"\ncommand timed out after {timeout_seconds}s").strip()[:limit],
                "truncated": False,
                "duration_ms": int((_time.time() - started) * 1000),
                "cwd": os.getcwd(),
                "timed_out": True,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "command": command,
                "exit_code": 1,
                "stdout": "",
                "stderr": f"{type(exc).__name__}: {exc}",
                "truncated": False,
                "duration_ms": int((_time.time() - started) * 1000),
                "cwd": os.getcwd(),
                "timed_out": False,
            }

    def restart_service(self) -> Dict[str, Any]:
        return {"restarted": False, "reason": "platform does not expose service control"}

    def uninstall_service(self) -> Dict[str, Any]:
        return {"uninstalled": False, "reason": "platform does not expose service removal"}


class PrivilegedHelper:
    """Allowlisted, auditable helper for approved enforcement actions.

    This MVP helper applies the allowlisted policy flags to a local journal
    file (state_dir) rather than altering production firewall/identity
    systems. A future helper can map the same action IDs to native APIs while
    keeping the agent core unprivileged.
    """

    ALLOWED = frozenset({
        "host.require_mfa", "host.disable_insecure_service", "host.restrict_remote_admin",
    })

    def __init__(self, state_path=None):
        self.state_path = state_path
        self.audit: List[Dict[str, Any]] = []

    def _load(self) -> Dict[str, Any]:
        if self.state_path is None:
            return {}
        try:
            import json
            return json.loads(open(self.state_path, "r", encoding="utf-8").read())
        except Exception:  # noqa: BLE001
            return {}

    def _save(self, state: Dict[str, Any]) -> None:
        if self.state_path is None:
            return
        import json
        from pathlib import Path
        p = Path(self.state_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    def apply(self, actions: List[str]) -> Dict[str, Any]:
        rejected = [a for a in actions if a not in self.ALLOWED]
        if rejected:
            raise ValueError(f"enforcement action not allowed: {rejected}")
        state = self._load()
        applied = {}
        for action in actions:
            state[action] = True
            applied[action] = True
            self.audit.append({"ts": time.time(), "action": action, "result": "applied"})
        self._save(state)
        return {"applied": applied, "state": state, "simulated": True}

    def verify(self, actions: List[str]) -> Dict[str, Any]:
        state = self._load()
        return {"verified": all(bool(state.get(a)) for a in actions),
                "state": state, "checked": list(actions)}

    def rollback(self, previous_state: Dict[str, Any]) -> Dict[str, Any]:
        allowed = {a: bool(previous_state.get(a)) for a in self.ALLOWED if a in previous_state}
        self._save(allowed)
        return {"state": allowed, "simulated": True}

    def current_state(self) -> Dict[str, Any]:
        return self._load()
