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
        self.state_dir: str | None = None

    # ------------------------------------------------------------ AiDR hooks
    def collect_security_events(self, limit: int = 100,
                                state: dict | None = None) -> tuple[list, dict]:
        """Collect new host security log records since the persisted cursor."""
        return [], (state or {})

    def default_scan_paths(self) -> List[str]:
        return []

    def run_yara_scan(self, rules: List[Dict[str, str]], paths: List[str] | None = None,
                      max_files: int = 1000, max_bytes: int = 2_000_000) -> Dict[str, Any]:
        """Scan bounded local files with the pure-Python YARA-subset engine."""
        import hashlib
        import json
        import os
        from ..yara_lite import YaraError, compile_source, scan_bytes

        compiled = []
        errors: List[str] = []
        for item in rules or []:
            try:
                for rule in compile_source(str(item.get("source") or "")):
                    rule.meta.setdefault("library_name", str(item.get("name") or ""))
                    compiled.append(rule)
            except YaraError as exc:
                errors.append(f"{item.get('name')}: {exc}")
        target_paths = [p for p in (paths or self.default_scan_paths()) if p]
        skip_dirs = {".git", "node_modules", "__pycache__", "venv", ".venv", "proc", "sys",
                     "dev", "run", "snap", "site-packages", "dist", "build"}
        max_files = max(1, min(int(max_files or 1000), 5000))
        max_bytes = max(1024, min(int(max_bytes or 2_000_000), 10_485_760))
        scanned = 0
        truncated = False
        matches: List[Dict[str, Any]] = []
        seen_files: set[str] = set()
        for root_target in target_paths:
            root_target = os.path.abspath(os.path.expanduser(root_target))
            if not os.path.exists(root_target):
                continue
            candidates: List[str] = []
            if os.path.isfile(root_target):
                candidates = [root_target]
            else:
                for dirpath, dirnames, filenames in os.walk(root_target, followlinks=False):
                    dirnames[:] = [d for d in dirnames if d not in skip_dirs
                                   and not d.startswith(".")
                                   and not d.lower().startswith("civicshield")]
                    for fn in filenames:
                        candidates.append(os.path.join(dirpath, fn))
            for path in sorted(candidates):
                if scanned >= max_files:
                    truncated = True
                    break
                if path in seen_files or os.path.islink(path):
                    continue
                seen_files.add(path)
                try:
                    st = os.stat(path)
                    if not os.path.isfile(path) or st.st_size > max_bytes:
                        continue
                    with open(path, "rb") as fh:
                        data = fh.read(max_bytes + 1)
                    if len(data) > max_bytes:
                        continue
                except OSError:
                    continue
                scanned += 1
                try:
                    found = scan_bytes(compiled, data, filename=os.path.basename(path))
                except Exception:  # noqa: BLE001 - one bad file must not stop the scan
                    continue
                if found:
                    sha = hashlib.sha256(data).hexdigest()
                    try:
                        mtime = os.path.getmtime(path)
                    except OSError:
                        mtime = 0
                    for m in found:
                        meta = m.get("meta") or {}
                        matches.append({
                            "rule": m["rule"],
                            "library_name": meta.get("library_name") or "",
                            "tags": m.get("tags") or [],
                            "meta": meta,
                            "severity": str(meta.get("severity") or "medium").lower(),
                            "matched_strings": m.get("matched_strings") or [],
                            "path": path,
                            "file_hash": sha,
                            "size": st.st_size,
                            "mtime": mtime,
                        })
            if truncated:
                break
        return {
            "scanned": scanned,
            "matches": matches,
            "errors": errors,
            "rules": len(compiled),
            "paths": target_paths,
            "truncated": truncated,
            "engine": "yara-lite",
        }

    def list_firewall_rules(self) -> Dict[str, Any]:
        return {"supported": False, "rules": [], "policy": {}, "error": "unsupported_platform"}

    def apply_response_action(self, action: str, target: str,
                              params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        return {"ok": False, "action": action, "target": target, "error": "unsupported_platform"}

    # ------------------------------------------------------- quarantine helpers
    def _quarantine_root(self):
        from pathlib import Path
        base = self.state_dir or "."
        root = Path(base) / "quarantine"
        root.mkdir(parents=True, exist_ok=True)
        return root

    def quarantine_file(self, target: str, reason: str = "") -> Dict[str, Any]:
        import hashlib
        import json
        import os
        import shutil
        import uuid
        src = os.path.abspath(os.path.expanduser(target))
        if not os.path.isfile(src):
            return {"ok": False, "error": "file_not_found", "target": target}
        root = self._quarantine_root()
        qid = uuid.uuid4().hex[:16]
        dest = root / f"{qid}.bin"
        try:
            sha = hashlib.sha256()
            with open(src, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    sha.update(chunk)
            size = os.path.getsize(src)
            mode = os.stat(src).st_mode & 0o777
            try:
                shutil.move(src, dest)
            except OSError:
                shutil.copy2(src, dest)
                os.unlink(src)
            meta = {"quarantine_id": qid, "original_path": src, "sha256": sha.hexdigest(),
                    "size": size, "mode": mode, "reason": reason, "heuristic": True}
            (root / f"{qid}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            try:
                os.chmod(dest, 0)
            except OSError:
                pass
            return {"ok": True, **meta, "quarantine_path": str(dest)}
        except OSError as exc:
            return {"ok": False, "error": f"quarantine_failed:{type(exc).__name__}", "detail": str(exc)[:200]}

    def restore_file(self, target: str) -> Dict[str, Any]:
        import json
        import os
        import shutil
        root = self._quarantine_root()
        meta = None
        qfile = None
        if (root / f"{target}.json").is_file():
            meta = json.loads((root / f"{target}.json").read_text(encoding="utf-8"))
            qfile = root / f"{target}.bin"
        else:
            for jf in sorted(root.glob("*.json"), reverse=True):
                try:
                    candidate = json.loads(jf.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if candidate.get("original_path") == target:
                    meta, qfile = candidate, root / f"{candidate['quarantine_id']}.bin"
                    break
        if not meta or not qfile or not qfile.is_file():
            return {"ok": False, "error": "quarantine_entry_not_found", "target": target}
        try:
            os.makedirs(os.path.dirname(meta["original_path"]) or ".", exist_ok=True)
            try:
                os.chmod(qfile, meta.get("mode") or 0o600)
            except OSError:
                pass
            shutil.move(str(qfile), meta["original_path"])
            (root / f"{meta['quarantine_id']}.json").unlink(missing_ok=True)
            return {"ok": True, "restored_path": meta["original_path"],
                    "quarantine_id": meta["quarantine_id"], "sha256": meta.get("sha256", "")}
        except OSError as exc:
            return {"ok": False, "error": f"restore_failed:{type(exc).__name__}", "detail": str(exc)[:200]}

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
