"""Windows platform adapter (read-only inventory + service interfaces)."""
from __future__ import annotations

import json
import os
import platform as _platform
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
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
        # IIS W3C access logs: web attacks against IIS are invisible to the
        # Windows event channels, so tail the IIS log files as a first-class
        # event source. Offsets are tracked per file so bursts are absorbed
        # incrementally without re-reading the whole log on every collection.
        try:
            iis_events = self._collect_iis_events(max(50, limit), st)
            events.extend(iis_events)
        except Exception:  # noqa: BLE001 - never fail Windows collection on IIS logs
            pass
        events.sort(key=lambda e: e["ts"])
        return events[:limit], st

    def _collect_iis_events(self, limit: int, st: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Incrementally parse IIS W3C access logs into AiDR web events."""
        root = (os.environ.get("CIVICSHIELD_IIS_LOG_DIR")
                or r"C:\inetpub\logs\LogFiles")
        if not os.path.isdir(root):
            return []
        offsets = dict(st.get("iis_offsets") or {})
        field_map = dict(st.get("iis_fields") or {})
        files: List[str] = []
        for dirpath, _dirs, names in os.walk(root):
            for name in names:
                if name.lower().endswith(".log"):
                    files.append(os.path.join(dirpath, name))
        files.sort(key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0)
        out: List[Dict[str, Any]] = []
        for path in files:
            if len(out) >= limit:
                break
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            off = int(offsets.get(path, 0) or 0)
            if off < 0 or off > size:
                off = 0
            if size <= off:
                continue
            try:
                with open(path, "rb") as fh:
                    fh.seek(off)
                    data = fh.read(512 * 1024)
            except OSError:
                continue
            last_nl = data.rfind(b"\n")
            if last_nl < 0:
                continue  # incomplete buffered line; retry next cycle
            chunk = data[:last_nl + 1]
            offsets[path] = off + len(chunk)
            lines = chunk.decode("utf-8", "replace").splitlines()
            fields = list(field_map.get(path) or [])
            for line in lines:
                if len(out) >= limit:
                    break
                line = line.strip()
                if not line:
                    continue
                if line.startswith("#"):
                    if line.startswith("#Fields:"):
                        fields = line[len("#Fields:"):].strip().split()
                        field_map[path] = fields
                    continue
                if not fields:
                    continue
                parts = line.split(" ")
                if len(parts) < len(fields):
                    parts += ["-"] * (len(fields) - len(parts))
                row = dict(zip(fields, parts))
                method = str(row.get("cs-method") or "").strip()
                cip = str(row.get("c-ip") or "").strip()
                if not method or method == "-" or not cip or cip == "-":
                    continue
                try:
                    ts = datetime.strptime(
                        f"{row.get('date','')} {row.get('time','')}",
                        "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
                except ValueError:
                    ts = time.time()
                stem = str(row.get("cs-uri-stem") or "/")
                query = str(row.get("cs-uri-query") or "")
                if query == "-":
                    query = ""
                uri = stem + ("?" + query if query else "")
                ua = str(row.get("cs(User-Agent)") or "")
                if ua == "-":
                    ua = ""
                username = str(row.get("cs-username") or "")
                if username == "-":
                    username = ""
                status = str(row.get("sc-status") or "")
                referer = str(row.get("cs(Referer)") or "")
                if referer == "-":
                    referer = ""
                msg = (f"{method} {uri} HTTP/1.1 | UA: {ua} | Status: {status}"
                       + (f" | Ref: {referer}" if referer else ""))
                out.append({
                    "ts": ts, "source": "windows-iis", "category": "web",
                    "severity": "low", "action": "http_request",
                    "message": msg[:2000], "src_ip": cip,
                    "dst_port": str(row.get("s-port") or ""),
                    "username": username,
                    "raw": {
                        "iis_log": path, "method": method, "uri_stem": stem,
                        "uri_query": query, "user_agent": ua, "status": status,
                        "referer": referer, "src_ip": cip,
                        "server_ip": str(row.get("s-ip") or ""),
                        "dst_port": str(row.get("s-port") or ""),
                        "hostname": self.hostname, "log_time": f"{row.get('date','')} {row.get('time','')}",
                    },
                })
        if len(offsets) > 80:
            keep = set(files[-60:])
            offsets = {k: v for k, v in offsets.items() if k in keep}
            field_map = {k: v for k, v in field_map.items() if k in keep}
        st["iis_offsets"] = offsets
        st["iis_fields"] = field_map
        return out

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
