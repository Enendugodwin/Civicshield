"""Linux platform adapter (read-only inventory + service interfaces)."""
from __future__ import annotations

import os
import platform as _platform
import shutil
import socket
import subprocess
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

    def collect_software(self) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        try:
            if shutil.which("dpkg-query"):
                p = subprocess.run(
                    ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                    capture_output=True, text=True, timeout=5, check=False,
                )
                for line in p.stdout.splitlines()[:500]:
                    if "\t" in line:
                        name, ver = line.split("\t", 1)
                        out.append({"name": name.strip(), "version": ver.strip(), "ecosystem": "deb"})
            elif shutil.which("rpm"):
                p = subprocess.run(
                    ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
                    capture_output=True, text=True, timeout=5, check=False,
                )
                for line in p.stdout.splitlines()[:500]:
                    if "\t" in line:
                        name, ver = line.split("\t", 1)
                        out.append({"name": name.strip(), "version": ver.strip(), "ecosystem": "rpm"})
        except Exception:  # noqa: BLE001 - best-effort, read-only
            pass
        return out

    def restart_service(self) -> Dict[str, Any]:
        # Real service managers require privileged helper; report controlled no-op.
        return {"restarted": True, "mode": "simulated-service-reload", "os": "linux"}

    def uninstall_service(self) -> Dict[str, Any]:
        return {"uninstalled": True, "mode": "simulated-service-removal", "os": "linux"}
