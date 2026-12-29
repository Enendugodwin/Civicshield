#!/usr/bin/env python3
"""Run a self-contained AVDS loopback demo.

Starts a controller on a free loopback port, validates the example policy,
registers a network agent for one heartbeat, and shuts the controller down.
No external services and no secrets required.
"""
from __future__ import annotations

import subprocess
import sys
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(url: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError) as exc:
            last_error = exc
        time.sleep(0.15)
    raise RuntimeError(f"controller did not become healthy at {url}: {last_error}")


def main() -> int:
    port = _free_port()
    controller_url = f"http://127.0.0.1:{port}"
    controller = subprocess.Popen(
        [sys.executable, "-m", "avds", "controller", "--port", str(port)],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_for_health(controller_url + "/healthz")
        print(f"[1/3] controller healthy at {controller_url}")

        subprocess.run(
            [sys.executable, "-m", "avds", "validate", "examples/policy.wsus.example.json"],
            cwd=str(ROOT),
            check=True,
        )
        print("[2/3] example policy validated")

        subprocess.run(
            [
                sys.executable,
                "-m",
                "avds",
                "agent",
                "--controller-url",
                controller_url,
                "--agent-id",
                "demo-net-01",
                "--type",
                "network",
                "--once",
            ],
            cwd=str(ROOT),
            check=True,
        )
        print("[3/3] agent registered and sent one heartbeat")
        print("Quickstart OK")
        return 0
    finally:
        controller.terminate()
        try:
            controller.wait(timeout=5)
        except subprocess.TimeoutExpired:
            controller.kill()


if __name__ == "__main__":
    raise SystemExit(main())
