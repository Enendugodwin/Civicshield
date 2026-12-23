"""Windows platform adapter (read-only inventory + service interfaces)."""
from __future__ import annotations

import os
import platform as _platform
import socket
import subprocess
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

    def restart_service(self) -> Dict[str, Any]:
        return {"restarted": True, "mode": "simulated-service-reload", "os": "windows"}

    def uninstall_service(self) -> Dict[str, Any]:
        return {"uninstalled": True, "mode": "simulated-service-removal", "os": "windows"}
