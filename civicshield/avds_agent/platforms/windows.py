"""Windows platform adapter (read-only inventory + service interfaces)."""
from __future__ import annotations

import json
import os
import platform as _platform
import re
import socket
import subprocess
import time
from typing import Any, Dict, List

from .base import BasePlatform


class WindowsPlatform(BasePlatform):
    os_name = "windows"

    def __init__(self, hostname: str | None = None):
        super().__init__(hostname or socket.gethostname())
        arch = _platform.machine() or "AMD64"
        self.arch = "arm64" if arch.lower() in ("arm64", "aarch64") else "x86_64"

    def os_version(self) -> str:
        try:
            return f"{_platform.system()} {_platform.release()} ({_platform.version()})"
        except Exception:  # noqa: BLE001
            return "Windows"

    def collect_inventory(self) -> Dict[str, Any]:
        return {
            "hostname": self.hostname,
            "os": "windows",
            "os_name": "windows",
            "os_version": self.os_version(),
            "arch": self.arch,
            "cpu_count": os.cpu_count() or 0,
            "memory_bytes": 0,
            "uptime_seconds": self.uptime_seconds(),
            "kernel": _platform.version(),
        }

    def collect_network(self) -> Dict[str, Any]:
        import socket
        import subprocess
        ip_address = ""
        mac_address = ""
        try:
            ip_address = socket.gethostbyname(socket.gethostname())
        except Exception:
            pass
        try:
            p = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway -ne $null} | Select-Object -First 1 | ForEach-Object { $_.IPv4Address.IPAddress; $_.NetAdapter.MacAddress }"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            lines = [x.strip() for x in p.stdout.splitlines() if x.strip()]
            if len(lines) >= 1 and lines[0]:
                ip_address = lines[0]
            if len(lines) >= 2 and lines[1]:
                mac_address = lines[1].lower()
        except Exception:
            pass
        return {"ip_address": ip_address, "mac_address": mac_address}

    def collect_software(self) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        try:
            p = subprocess.run(
                ["reg", "query", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall", "/s"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            name = ver = ""
            for line in p.stdout.splitlines():
                line = line.strip()
                if line.startswith("DisplayName"):
                    name = line.split("REG_SZ", 1)[-1].strip()
                elif line.startswith("DisplayVersion"):
                    ver = line.split("REG_SZ", 1)[-1].strip()
                    if name:
                        out.append({"name": name, "version": ver, "ecosystem": "windows"})
                        name = ver = ""
                if len(out) >= 200:
                    break
        except Exception:  # noqa: BLE001 - best-effort, read-only
            pass
        return out

    # ------------------------------------------------------------------ AiDR
    def default_scan_paths(self) -> List[str]:
        return [r"C:\Users\Public", r"C:\Windows\Temp", r"C:\Temp", r"C:\ProgramData"]

    @staticmethod
    def _ps(script: str, timeout: int = 25) -> Dict[str, Any]:
        try:
            p = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                capture_output=True, text=True, timeout=timeout, check=False)
            return {"rc": p.returncode, "stdout": p.stdout or "", "stderr": p.stderr or ""}
        except Exception as exc:  # noqa: BLE001
            return {"rc": 1, "stdout": "", "stderr": f"{type(exc).__name__}: {exc}"[:500]}

    def collect_security_events(self, limit: int = 100,
                                state: dict | None = None) -> tuple[list, dict]:
        st = dict(state or {})
        limit = max(1, min(int(limit or 100), 300))
        prev = dict(st.get("record_ids") or {})
        channels = ["Security", "System", "Microsoft-Windows-Windows Defender/Operational"]
        entries = ", ".join(
            "@{name='%s'; last=%d}" % (ch, int(prev.get(ch, 0) or 0)) for ch in channels)
        per_channel = max(20, min(200, limit))
        script = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$out=@{};"
            f"$chs=@({entries});"
            "foreach($c in $chs){"
            f"  $ev=Get-WinEvent -LogName $c.name -MaxEvents 500 | Where-Object {{$_.RecordId -gt $c.last}} | Select-Object -Last {per_channel};"
            "  $arr=@();"
            "  foreach($e in $ev){"
            "    $arr += [pscustomobject]@{ts=[math]::Round($e.TimeCreated.ToFileTimeUtc()/10000000 - 11644473600,3);"
            "      record_id=$e.RecordId; event_id=$e.Id; provider=$e.ProviderName;"
            "      level=[string]$e.LevelDisplayName; message=([string]$e.Message)}"
            "  };"
            "  $out[$c.name]=$arr"
            "};"
            "$out | ConvertTo-Json -Depth 4 -Compress"
        )
        res = self._ps(script, timeout=25)
        events: List[Dict[str, Any]] = []
        if res["rc"] == 0 and res["stdout"].strip():
            try:
                data = json.loads(res["stdout"])
            except ValueError:
                data = {}
            if isinstance(data, dict):
                record_ids = {k: int(v or 0) for k, v in prev.items()}
                for ch, rows in data.items():
                    if isinstance(rows, dict):
                        rows = [rows]
                    if not isinstance(rows, list):
                        continue
                    max_rid = record_ids.get(ch, 0)
                    for row in rows:
                        if not isinstance(row, dict):
                            continue
                        rid = int(row.get("record_id") or 0)
                        max_rid = max(max_rid, rid)
                        try:
                            eid = int(row.get("event_id") or 0)
                        except (TypeError, ValueError):
                            eid = 0
                        ts = float(row.get("ts") or time.time())
                        msg = str(row.get("message") or "")
                        src = ("windows-security" if ch == "Security" else
                               "windows-defender" if "Defender" in ch else "windows-system")
                        events.append({
                            "ts": ts, "source": src, "message": msg[:2000],
                            "raw": {"channel": ch, "event_id": eid, "record_id": rid,
                                    "provider": str(row.get("provider") or ""),
                                    "level": str(row.get("level") or ""),
                                    "hostname": self.hostname},
                        })
                    record_ids[ch] = max_rid
                st["record_ids"] = record_ids
        events.sort(key=lambda e: e["ts"])
        return events[:limit], st

    @staticmethod
    def _netsh(args: List[str], timeout: int = 12) -> Dict[str, Any]:
        try:
            p = subprocess.run(["netsh", "advfirewall"] + args, capture_output=True,
                               text=True, timeout=timeout, check=False)
            return {"rc": p.returncode, "stdout": (p.stdout or "")[:2000],
                    "stderr": (p.stderr or "")[:1000]}
        except Exception as exc:  # noqa: BLE001
            return {"rc": 1, "stdout": "", "stderr": f"{type(exc).__name__}: {exc}"[:300]}

    def list_firewall_rules(self) -> Dict[str, Any]:
        script = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$profiles=@(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{"
            " name=$_.Name; enabled=[bool]$_.Enabled; inbound=[string]$_.DefaultInboundAction;"
            " outbound=[string]$_.DefaultOutboundAction } });"
            "$rules=@(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {$_.Enabled -eq 'True'} | Select-Object -First 120 | ForEach-Object {"
            " $af=$_ | Get-NetFirewallAddressFilter; $pf=$_ | Get-NetFirewallPortFilter;"
            " [pscustomobject]@{ name=[string]$_.DisplayName; direction=[string]$_.Direction;"
            " action=[string]$_.Action; protocol=[string]$pf.Protocol; port=[string]$pf.LocalPort;"
            " remote=([string]($af.RemoteAddress -join ',')); managed=($_.DisplayName -like 'CivicShield*') } });"
            "@{profiles=$profiles; rules=$rules} | ConvertTo-Json -Depth 5 -Compress"
        )
        res = self._ps(script, timeout=45)
        if res["rc"] != 0 or not res["stdout"].strip():
            return {"supported": False, "rules": [], "policy": {},
                    "error": (res["stderr"] or "powershell_failed")[:300], "collected_at": time.time()}
        try:
            data = json.loads(res["stdout"])
        except ValueError:
            data = {}
        profiles = data.get("profiles") if isinstance(data, dict) else []
        if isinstance(profiles, dict):
            profiles = [profiles]
        policy = {}
        for prof in profiles or []:
            if isinstance(prof, dict):
                policy[str(prof.get("name") or "")] = {
                    "enabled": prof.get("enabled"),
                    "inbound": prof.get("inbound"), "outbound": prof.get("outbound")}
        rules = data.get("rules") if isinstance(data, dict) else []
        if isinstance(rules, dict):
            rules = [rules]
        return {"supported": True, "engine": "windows-firewall", "policy": policy,
                "rules": [r for r in (rules or []) if isinstance(r, dict)],
                "collected_at": time.time()}

    def apply_response_action(self, action: str, target: str,
                              params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        params = params or {}
        logs: List[Dict[str, Any]] = []
        try:
            if action in ("quarantine_file", "restore_file"):
                if action == "quarantine_file":
                    return self.quarantine_file(target, reason=str(params.get("reason") or ""))
                return self.restore_file(target)
            if action == "kill_process":
                args = (["/PID", target, "/F", "/T"] if target.isdigit() else ["/IM", target, "/F"])
                try:
                    p = subprocess.run(["taskkill"] + args, capture_output=True, text=True,
                                       timeout=12, check=False)
                    return {"ok": p.returncode == 0, "action": action, "target": target,
                            "stdout": (p.stdout or "")[:1000], "stderr": (p.stderr or "")[:500],
                            **({} if p.returncode == 0 else {"error": "taskkill_failed"})}
                except Exception as exc:  # noqa: BLE001
                    return {"ok": False, "action": action, "error": f"{type(exc).__name__}: {exc}"[:200]}
            if action in ("block_ip", "unblock_ip"):
                for d, label in (("in", "In"), ("out", "Out")):
                    rname = f"CivicShield_AiDR_Block_{label}_{target}"
                    if action == "block_ip":
                        r = self._netsh(["firewall", "add", "rule", f"name={rname}", f"dir={d}",
                                         "action=block", f"remoteip={target}", "enable=yes", "profile=any"])
                    else:
                        r = self._netsh(["firewall", "delete", "rule", f"name={rname}", f"dir={d}"])
                    logs.append({"dir": d, "rule": rname, "rc": r["rc"], "msg": (r["stdout"] or r["stderr"]).strip()[:200]})
                ok = all(x["rc"] == 0 for x in logs)
                return {"ok": ok, "action": action, "target": target, "logs": logs,
                        **({} if ok else {"error": "netsh_failed"})}
            if action == "isolate_host":
                r = self._netsh(["set", "allprofiles", "firewallpolicy", "blockinboundalways,blockoutbound"])
                if r["rc"] != 0:
                    r = self._netsh(["set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"])
                logs.append({"cmd": "firewallpolicy blockinbound,blockoutbound", "rc": r["rc"],
                             "msg": (r["stdout"] or r["stderr"]).strip()[:200]})
                allow = [str(x) for x in (params.get("allow_ips") or [])]
                if "127.0.0.1" not in allow:
                    allow.append("127.0.0.1")
                for idx, ip in enumerate(allow[:9]):
                    rr = self._netsh(["firewall", "add", "rule", f"name=CivicShield_AiDR_Isolate_Allow_{idx}",
                                      "dir=out", "action=allow", f"remoteip={ip}", "enable=yes", "profile=any"])
                    logs.append({"rule": f"Isolate_Allow_{idx}", "ip": ip, "rc": rr["rc"]})
                for proto, suffix in (("udp", "UDP"), ("tcp", "TCP")):
                    rr = self._netsh(["firewall", "add", "rule", f"name=CivicShield_AiDR_Isolate_DNS_{suffix}",
                                      "dir=out", "action=allow", f"protocol={proto}", "remoteport=53",
                                      "enable=yes", "profile=any"])
                    logs.append({"rule": f"Isolate_DNS_{suffix}", "rc": rr["rc"]})
                return {"ok": all(x.get("rc") == 0 for x in logs), "action": action,
                        "target": target, "allow_ips": allow, "logs": logs}
            if action == "restore_host":
                for idx in range(9):
                    r = self._netsh(["firewall", "delete", "rule", f"name=CivicShield_AiDR_Isolate_Allow_{idx}", "dir=out"])
                    logs.append({"rule": f"Isolate_Allow_{idx}", "rc": r["rc"]})
                for suffix in ("UDP", "TCP"):
                    r = self._netsh(["firewall", "delete", "rule", f"name=CivicShield_AiDR_Isolate_DNS_{suffix}", "dir=out"])
                    logs.append({"rule": f"Isolate_DNS_{suffix}", "rc": r["rc"]})
                r = self._netsh(["set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
                logs.append({"cmd": "firewallpolicy blockinbound,allowoutbound", "rc": r["rc"]})
                return {"ok": r["rc"] == 0, "action": action, "target": target, "logs": logs}
            if action in ("firewall_allow", "firewall_block", "firewall_remove"):
                slug = re.sub(r"[^A-Za-z0-9_.-]", "_", target)[:60]
                if action == "firewall_remove":
                    removed = 0
                    for d in ("in", "out"):
                        rname = f"CivicShield_AiDR_FW_{d}_{slug}"
                        r = self._netsh(["firewall", "delete", "rule", f"name={rname}", f"dir={d}"])
                        logs.append({"rule": rname, "rc": r["rc"]})
                        if r["rc"] == 0:
                            removed += 1
                    return {"ok": removed > 0, "action": action, "target": target,
                            "removed": removed, "logs": logs,
                            **({} if removed else {"error": "rule_not_found"})}
                direction = str(params.get("direction") or "inbound").lower()
                d = "in" if direction == "inbound" else "out"
                rname = f"CivicShield_AiDR_FW_{d}_{slug}"
                # replace existing rule with the same managed name
                self._netsh(["firewall", "delete", "rule", f"name={rname}", f"dir={d}"])
                args = ["firewall", "add", "rule", f"name={rname}", f"dir={d}",
                        f"action={'allow' if action == 'firewall_allow' else 'block'}",
                        f"remoteip={params.get('remote') or 'any'}", "enable=yes", "profile=any"]
                proto = str(params.get("protocol") or "any")
                if proto != "any":
                    args.append(f"protocol={proto}")
                    port = str(params.get("port") or "")
                    if port and proto in ("tcp", "udp"):
                        args.append(f"localport={port.replace(':', '-')}")
                r = self._netsh(args)
                logs.append({"rule": rname, "rc": r["rc"], "msg": (r["stdout"] or r["stderr"]).strip()[:200]})
                return {"ok": r["rc"] == 0, "action": action, "target": target,
                        "direction": direction, "rule_name": rname, "logs": logs,
                        **({} if r["rc"] == 0 else {"error": (r["stderr"] or "netsh_failed").strip()[:200]})}
            return {"ok": False, "action": action, "error": "unsupported_action"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "action": action, "target": target,
                    "error": f"{type(exc).__name__}: {exc}"[:300], "logs": logs}

    def restart_service(self) -> Dict[str, Any]:
        return {"restarted": True, "mode": "simulated-service-reload", "os": "windows"}

    def uninstall_service(self) -> Dict[str, Any]:
        return {"uninstalled": True, "mode": "simulated-service-removal", "os": "windows"}
