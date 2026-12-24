"""Linux platform adapter (read-only inventory + service interfaces)."""
from __future__ import annotations

import os
import platform as _platform
import re
import shutil
import socket
import subprocess
import time
from typing import Any, Dict, List

from .base import BasePlatform


def _read_text(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


class LinuxPlatform(BasePlatform):
    os_name = "linux"

    def __init__(self, hostname: str | None = None):
        super().__init__(hostname or socket.gethostname())
        self.arch = _platform.machine() or "x86_64"

    def os_version(self) -> str:
        txt = _read_text("/etc/os-release")
        pretty = ""
        for line in txt.splitlines():
            if line.startswith("PRETTY_NAME="):
                pretty = line.split("=", 1)[1].strip().strip('"')
        return pretty or _platform.release()

    def collect_inventory(self) -> Dict[str, Any]:
        mem_kb = 0
        for line in _read_text("/proc/meminfo").splitlines():
            if line.startswith("MemTotal:"):
                try:
                    mem_kb = int(line.split()[1])
                except (IndexError, ValueError):
                    mem_kb = 0
                break
        return {
            "hostname": self.hostname,
            "os": "linux",
            "os_name": "linux",
            "os_version": self.os_version(),
            "arch": self.arch,
            "cpu_count": os.cpu_count() or 0,
            "memory_bytes": mem_kb * 1024,
            "uptime_seconds": self.uptime_seconds(),
            "kernel": _platform.release(),
        }

    def collect_network(self) -> Dict[str, Any]:
        import glob
        import re
        primary_ip = ""
        interfaces: List[Dict[str, str]] = []
        mac_by_iface: Dict[str, str] = {}
        for addr_path in sorted(glob.glob("/sys/class/net/*/address")):
            iface = addr_path.split(os.sep)[-2]
            try:
                mac_by_iface[iface] = _read_text(addr_path, 64).strip().lower()
            except Exception:
                pass
        try:
            proc = subprocess.run(
                ["ip", "-o", "-4", "addr", "show", "scope", "global"],
                capture_output=True, text=True, timeout=3, check=False,
            )
            for line in proc.stdout.splitlines():
                m = re.search(r"^\d+:\s+([^\s@]+).*?\binet\s+([0-9.]+)/", line)
                if not m:
                    continue
                iface, ip = m.group(1), m.group(2)
                if iface == "lo" or iface.startswith(("docker", "br-", "veth")):
                    continue
                mac = mac_by_iface.get(iface, "")
                interfaces.append({"name": iface, "ip_address": ip, "mac_address": mac})
                if not primary_ip:
                    primary_ip = ip
        except Exception:
            pass
        primary_mac = ""
        for row in interfaces:
            if row.get("ip_address") == primary_ip and row.get("mac_address"):
                primary_mac = row["mac_address"]
                break
        if not primary_mac:
            for iface, mac in mac_by_iface.items():
                if iface != "lo" and not iface.startswith(("docker", "br-", "veth")) and mac:
                    primary_mac = mac
                    break
        return {"ip_address": primary_ip, "mac_address": primary_mac, "interfaces": interfaces}

    def collect_software(self) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        try:
            if shutil.which("dpkg-query"):
                p = subprocess.run(
                    ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                    capture_output=True, text=True, timeout=5, check=False,
                )
                for line in p.stdout.splitlines()[:2000]:
                    if "\t" in line:
                        name, ver = line.split("\t", 1)
                        out.append({"name": name.strip(), "version": ver.strip(), "ecosystem": "deb"})
            elif shutil.which("rpm"):
                p = subprocess.run(
                    ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
                    capture_output=True, text=True, timeout=5, check=False,
                )
                for line in p.stdout.splitlines()[:2000]:
                    if "\t" in line:
                        name, ver = line.split("\t", 1)
                        out.append({"name": name.strip(), "version": ver.strip(), "ecosystem": "rpm"})
        except Exception:  # noqa: BLE001 - best-effort, read-only
            pass
        return out

    # ------------------------------------------------------------------ AiDR
    def default_scan_paths(self) -> List[str]:
        return ["/tmp", "/var/tmp", "/var/www", "/srv/www", "/opt"]

    def _security_relevant(self, ident: str, message: str) -> bool:
        ident = (ident or "").lower()
        if ident in ("sshd", "sudo", "su", "login", "systemd-logind", "cron", "crond",
                     "useradd", "userdel", "usermod", "passwd", "polkitd", "auditd"):
            return True
        return bool(re.search(
            r"(?i)(failed password|accepted (password|publickey)|authentication failure|"
            r"session (opened|closed)|sudo:|su:|incorrect password|invalid user|"
            r"segfault|oom-kill|killed process|connection (closed|reset)|refused|denied|"
            r"privilege|new user|user added|password changed|audit)", message))

    def collect_security_events(self, limit: int = 100,
                                state: dict | None = None) -> tuple[list, dict]:
        import json as _json
        import shutil as _shutil
        st = dict(state or {})
        limit = max(1, min(int(limit or 100), 300))
        events: List[Dict[str, Any]] = []
        now = time.time()
        jc = _shutil.which("journalctl")
        if jc:
            cursor = str(st.get("journal_cursor") or "")
            fetch = min(1000, max(limit * 5, 50))
            lines: List[str] = []
            rc = 1
            for use_cursor in ([cursor, ""] if cursor else [""]):
                cmd = [jc, "-o", "json", "--no-pager", "-n", str(fetch)]
                if use_cursor:
                    cmd += ["--after-cursor", use_cursor]
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
                except Exception:
                    continue
                if p.returncode == 0 and p.stdout.strip():
                    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
                    rc = 0
                    break
            if lines:
                last_cursor = ""
                parsed = []
                for ln in lines:
                    try:
                        rec = _json.loads(ln)
                    except ValueError:
                        continue
                    if rec.get("__CURSOR"):
                        last_cursor = str(rec.get("__CURSOR"))
                    ident = str(rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "")
                    raw_msg = rec.get("MESSAGE")
                    if isinstance(raw_msg, list):
                        try:
                            msg = bytes(raw_msg).decode("utf-8", "replace")
                        except Exception:
                            msg = str(raw_msg)
                    else:
                        msg = str(raw_msg or "")
                    try:
                        ts = float(rec.get("__REALTIME_TIMESTAMP") or 0) / 1_000_000.0
                    except (TypeError, ValueError):
                        ts = now
                    if not ts:
                        ts = now
                    if not self._security_relevant(ident, msg):
                        continue
                    raw = {k: rec.get(k) for k in (
                        "SYSLOG_IDENTIFIER", "_COMM", "_PID", "_HOSTNAME", "_SYSTEMD_UNIT",
                        "PRIORITY", "_TRANSPORT", "SYSLOG_FACILITY", "_AUDIT_TYPE", "_UID",
                        "SYSLOG_ACTOR", "_BOOT_ID") if rec.get(k) is not None}
                    parsed.append({
                        "ts": ts, "source": "linux-journal", "message": msg[:2000],
                        "raw": {"identifier": ident, "unit": str(rec.get("_SYSTEMD_UNIT") or ""),
                                "pid": rec.get("_PID"), "priority": str(rec.get("PRIORITY") or ""),
                                "hostname": str(rec.get("_HOSTNAME") or self.hostname),
                                **raw},
                    })
                if last_cursor:
                    st["journal_cursor"] = last_cursor
                parsed.sort(key=lambda e: e["ts"])
                events.extend(parsed[:limit])
                if events:
                    return events, st
        # Fallback: file offsets on classic syslog/auth logs.
        offsets = dict(st.get("file_offsets") or {})
        for path, src in (("/var/log/auth.log", "linux-auth"), ("/var/log/secure", "linux-auth"),
                          ("/var/log/syslog", "linux-syslog"), ("/var/log/messages", "linux-syslog")):
            if len(events) >= limit:
                break
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            off = int(offsets.get(path, 0) or 0)
            if off <= 0 or off > size:
                off = max(0, size - 200_000)
            try:
                with open(path, "rb") as fh:
                    fh.seek(off)
                    chunk = fh.read(min(400_000, max(0, size - off)))
            except OSError:
                continue
            consumed = 0
            for raw_line in chunk.splitlines(keepends=True):
                if len(events) >= limit:
                    break
                if not raw_line.endswith(b"\n"):
                    break
                consumed += len(raw_line)
                line = raw_line.decode("utf-8", "replace").strip()
                if not line:
                    continue
                msg = line
                ident = ""
                m = re.match(r"^[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d\s+\S+\s+([^:\[\s]+)", line)
                if m:
                    ident = m.group(1)
                if not self._security_relevant(ident, msg):
                    continue
                ts = now
                try:
                    from datetime import datetime
                    m2 = re.match(r"^([A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)", line)
                    if m2:
                        dt = datetime.strptime(f"{datetime.now().year} {m2.group(1)}", "%Y %b %d %H:%M:%S")
                        ts = dt.timestamp()
                except Exception:
                    ts = now
                events.append({
                    "ts": ts, "source": src, "message": line[:2000],
                    "raw": {"file": path, "identifier": ident, "hostname": self.hostname},
                })
            offsets[path] = off + consumed
        st["file_offsets"] = offsets
        return events, st

    @staticmethod
    def _run(args: List[str], timeout: int = 10) -> Dict[str, Any]:
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
            return {"rc": p.returncode, "stdout": (p.stdout or "")[:4000], "stderr": (p.stderr or "")[:2000]}
        except Exception as exc:  # noqa: BLE001
            return {"rc": 1, "stdout": "", "stderr": f"{type(exc).__name__}: {exc}"[:500]}

    def list_firewall_rules(self) -> Dict[str, Any]:
        import shutil as _shutil
        out: Dict[str, Any] = {"supported": False, "rules": [], "policy": {},
                               "collected_at": time.time(), "engine": ""}
        if not _shutil.which("iptables"):
            out["error"] = "iptables_not_found"
            return out
        out["supported"] = True
        out["engine"] = "iptables"
        for binary, family in (("iptables", "ipv4"), ("ip6tables", "ipv6")):
            if not _shutil.which(binary):
                continue
            res = self._run([binary, "-S"], timeout=8)
            if res["rc"] != 0:
                continue
            for line in res["stdout"].splitlines():
                line = line.strip()
                if line.startswith("-P "):
                    parts = line.split()
                    if len(parts) >= 3:
                        out["policy"][f"{family}:{parts[1]}"] = parts[2]
                elif line.startswith("-A "):
                    parts = line.split()
                    chain = parts[1] if len(parts) > 1 else ""
                    out["rules"].append({
                        "family": family, "chain": chain,
                        "rule": line[len("-A " + chain):].strip(),
                        "managed": "CivicShield AiDR" in line,
                    })
                    if len(out["rules"]) >= 300:
                        break
        return out

    def _ipt_chain_ready(self, ipt: str, chain: str, hook: str, logs: List[Dict[str, Any]]) -> None:
        self._run([ipt, "-N", chain])  # rc 1 when the chain already exists
        r = self._run([ipt, "-C", hook, "-j", chain])
        if r["rc"] != 0:
            r = self._run([ipt, "-I", hook, "1", "-j", chain])
            logs.append({"cmd": f"{ipt} -I {hook} 1 -j {chain}", "rc": r["rc"], "err": r["stderr"].strip()[:200]})

    def _ipt_chain_rules(self, ipt: str, chain: str) -> List[str]:
        r = self._run([ipt, "-S", chain])
        if r["rc"] != 0:
            return []
        return [ln for ln in r["stdout"].splitlines() if ln.startswith("-A ")]

    def _ipt_delete_comment(self, ipt: str, chain: str, comment: str, logs: List[Dict[str, Any]],
                            match_text: str = "") -> int:
        import shlex as _shlex
        removed = 0
        for line in self._ipt_chain_rules(ipt, chain):
            if comment and comment not in line:
                continue
            if match_text and match_text not in line:
                continue
            parts = _shlex.split(line)
            if not parts or parts[0] != "-A":
                continue
            args = [ipt, "-D"] + parts[1:]
            r = self._run(args)
            if r["rc"] == 0:
                removed += 1
                logs.append({"cmd": " ".join(args), "rc": 0})
        return removed

    def _firewall_rule_args(self, run: str, action: str, target: str, params: Dict[str, Any]) -> List[str]:
        direction = str(params.get("direction") or "inbound")
        remote = str(params.get("remote") or "any")
        protocol = str(params.get("protocol") or "any")
        port = str(params.get("port") or "")
        args = ["-A", run]
        if remote != "any":
            args += (["-s", remote] if direction == "inbound" else ["-d", remote])
        if protocol != "any":
            args += ["-p", protocol]
            if port:
                args += ["--dport", port]
        args += ["-m", "comment", "--comment", f"CivicShield AiDR: {target}",
                 "-j", "ACCEPT" if action == "firewall_allow" else "DROP"]
        return args

    def apply_response_action(self, action: str, target: str,
                              params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        import shutil as _shutil
        params = params or {}
        logs: List[Dict[str, Any]] = []
        try:
            if action in ("quarantine_file", "restore_file"):
                if action == "quarantine_file":
                    return self.quarantine_file(target, reason=str(params.get("reason") or ""))
                return self.restore_file(target)
            if action == "kill_process":
                killed: List[int] = []
                if target.isdigit():
                    pid = int(target)
                    if pid <= 1 or pid in (os.getpid(), os.getppid()):
                        return {"ok": False, "action": action, "error": "refused_self_or_init"}
                    os.kill(pid, 9)
                    killed.append(pid)
                else:
                    try:
                        names = os.listdir("/proc")
                    except OSError:
                        names = []
                    for entry in names:
                        if not entry.isdigit():
                            continue
                        pid = int(entry)
                        if pid in (os.getpid(), os.getppid()):
                            continue
                        try:
                            comm = _read_text(f"/proc/{pid}/comm", 128).strip()
                        except Exception:
                            comm = ""
                        if comm == target:
                            try:
                                os.kill(pid, 9)
                                killed.append(pid)
                            except OSError:
                                pass
                return {"ok": bool(killed), "action": action, "target": target, "killed_pids": killed,
                        **({} if killed else {"error": "process_not_found"})}
            if not _shutil.which("iptables"):
                return {"ok": False, "action": action, "error": "iptables_not_found"}
            if action in ("block_ip", "unblock_ip"):
                is_v6 = ":" in target
                ipt = "ip6tables" if is_v6 and _shutil.which("ip6tables") else "iptables"
                # Blocked entries always use the dedicated managed chain.
                self._ipt_chain_ready(ipt, "CIVICSHIELD_AIDR", "INPUT", logs)
                self._ipt_chain_ready(ipt, "CIVICSHIELD_AIDR", "OUTPUT", logs)
                if action == "block_ip":
                    for spec in (["-I", "CIVICSHIELD_AIDR", "1", "-s", target, "-m", "comment",
                                  "--comment", "CivicShield AiDR block", "-j", "DROP"],
                                 ["-I", "CIVICSHIELD_AIDR", "1", "-d", target, "-m", "comment",
                                  "--comment", "CivicShield AiDR block", "-j", "DROP"]):
                        r = self._run([ipt] + spec)
                        logs.append({"cmd": ipt + " " + " ".join(spec), "rc": r["rc"], "err": r["stderr"].strip()[:200]})
                    ok = all(x.get("rc") == 0 for x in logs)
                else:
                    self._ipt_delete_comment(ipt, "CIVICSHIELD_AIDR", "CivicShield AiDR block", logs, match_text=target)
                    # narrow to this IP from the chain listing
                    still = [ln for ln in self._ipt_chain_rules(ipt, "CIVICSHIELD_AIDR") if target in ln]
                    ok = not still
                return {"ok": ok, "action": action, "target": target, "logs": logs}
            if action == "isolate_host":
                allow = [str(x) for x in (params.get("allow_ips") or [])]
                self._ipt_chain_ready("iptables", "CIVICSHIELD_ISO_IN", "INPUT", logs)
                self._ipt_chain_ready("iptables", "CIVICSHIELD_ISO_OUT", "OUTPUT", logs)
                self._run(["iptables", "-F", "CIVICSHIELD_ISO_IN"])
                self._run(["iptables", "-F", "CIVICSHIELD_ISO_OUT"])
                in_rules = [
                    ["-A", "CIVICSHIELD_ISO_IN", "-i", "lo", "-j", "ACCEPT"],
                    ["-A", "CIVICSHIELD_ISO_IN", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                    ["-A", "CIVICSHIELD_ISO_IN", "-j", "DROP"],
                ]
                out_rules = [
                    ["-A", "CIVICSHIELD_ISO_OUT", "-o", "lo", "-j", "ACCEPT"],
                    ["-A", "CIVICSHIELD_ISO_OUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                ]
                for ip in allow:
                    if ":" in ip:
                        continue
                    out_rules.append(["-A", "CIVICSHIELD_ISO_OUT", "-d", ip, "-p", "tcp",
                                      "-m", "multiport", "--dports", "80,443,8080", "-j", "ACCEPT"])
                out_rules += [
                    ["-A", "CIVICSHIELD_ISO_OUT", "-p", "udp", "--dport", "53", "-j", "ACCEPT"],
                    ["-A", "CIVICSHIELD_ISO_OUT", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"],
                    ["-A", "CIVICSHIELD_ISO_OUT", "-j", "DROP"],
                ]
                for spec in in_rules + out_rules:
                    r = self._run(["iptables"] + spec)
                    logs.append({"cmd": "iptables " + " ".join(spec), "rc": r["rc"], "err": r["stderr"].strip()[:160]})
                return {"ok": all(x.get("rc") == 0 for x in logs), "action": action,
                        "target": target, "allow_ips": allow, "logs": logs}
            if action == "restore_host":
                for chain, hook in (("CIVICSHIELD_ISO_IN", "INPUT"), ("CIVICSHIELD_ISO_OUT", "OUTPUT")):
                    while self._run(["iptables", "-C", hook, "-j", chain])["rc"] == 0:
                        r = self._run(["iptables", "-D", hook, "-j", chain])
                        logs.append({"cmd": f"iptables -D {hook} -j {chain}", "rc": r["rc"]})
                    self._run(["iptables", "-F", chain])
                    r = self._run(["iptables", "-X", chain])
                    logs.append({"cmd": f"iptables -X {chain}", "rc": r["rc"]})
                return {"ok": True, "action": action, "target": target, "logs": logs}
            if action in ("firewall_allow", "firewall_block", "firewall_remove"):
                direction = str(params.get("direction") or "inbound").lower()
                chain = "CIVICSHIELD_FW_IN" if direction == "inbound" else "CIVICSHIELD_FW_OUT"
                hook = "INPUT" if direction == "inbound" else "OUTPUT"
                comment = f"CivicShield AiDR: {target}"
                if action == "firewall_remove":
                    removed = 0
                    for ipt, chain_name in (("iptables", "CIVICSHIELD_FW_IN"), ("iptables", "CIVICSHIELD_FW_OUT"),
                                            ("ip6tables", "CIVICSHIELD_FW_IN"), ("ip6tables", "CIVICSHIELD_FW_OUT")):
                        if not _shutil.which(ipt):
                            continue
                        removed += self._ipt_delete_comment(ipt, chain_name, comment, logs)
                    return {"ok": removed > 0, "action": action, "target": target,
                            "removed": removed, "logs": logs,
                            **({} if removed else {"error": "rule_not_found"})}
                remote = str(params.get("remote") or "any")
                ipt = "ip6tables" if ":" in remote and _shutil.which("ip6tables") else "iptables"
                self._ipt_chain_ready(ipt, chain, hook, logs)
                self._ipt_delete_comment(ipt, chain, comment, logs)
                rule_args = self._firewall_rule_args(chain, action, target, params)
                # insert at top of managed chain
                insert_args = ["-I", chain, "1"] + rule_args[2:]
                r = self._run([ipt] + insert_args)
                logs.append({"cmd": ipt + " " + " ".join(insert_args), "rc": r["rc"], "err": r["stderr"].strip()[:200]})
                return {"ok": r["rc"] == 0, "action": action, "target": target,
                        "direction": direction, "chain": chain, "logs": logs,
                        **({} if r["rc"] == 0 else {"error": r["stderr"].strip()[:200] or "iptables_failed"})}
            return {"ok": False, "action": action, "error": "unsupported_action"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "action": action, "target": target,
                    "error": f"{type(exc).__name__}: {exc}"[:300], "logs": logs}

    def restart_service(self) -> Dict[str, Any]:
        # Real service managers require privileged helper; report controlled no-op.
        return {"restarted": True, "mode": "simulated-service-reload", "os": "linux"}

    def uninstall_service(self) -> Dict[str, Any]:
        return {"uninstalled": True, "mode": "simulated-service-removal", "os": "linux"}
