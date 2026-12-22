"""CLI entrypoint for the CivicShield AVDS endpoint agent.

Examples:
  python -m avds_agent enroll --api https://civicshield.example.com --token avds_enroll_...
  python -m avds_agent run --api https://civicshield.example.com --once
  python -m avds_agent run --simulate --os linux --arch x86_64 --once
  python -m avds_agent status
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .core import AVDSAgent, HttpTransport
from .platforms import LinuxPlatform, SimulatedPlatform, WindowsPlatform
from .spec import AGENT_VERSION


def default_state_dir() -> Path:
    env = os.environ.get("AVDS_STATE_DIR")
    if env:
        return Path(env)
    return Path.home() / ".civicshield-avds"


def build_platform(args) -> object:
    if args.simulate or args.platform == "simulated":
        return SimulatedPlatform(os_name=getattr(args, "os", None) or "linux",
                                 arch=getattr(args, "arch", None) or "x86_64",
                                 hostname=getattr(args, "hostname", None) or "sim-host-01")
    if args.platform == "windows" or (args.platform is None and sys.platform.startswith("win")):
        return WindowsPlatform(hostname=getattr(args, "hostname", None))
    return LinuxPlatform(hostname=getattr(args, "hostname", None))


def cmd_enroll(args) -> int:
    plat = build_platform(args)
    transport = HttpTransport(args.api)
    agent = AVDSAgent(args.state_dir, plat, transport=transport, agent_version=args.agent_version)
    try:
        data = agent.enroll(args.token, name=args.name, group_name=args.group)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps({
        "ok": True, "agent_id": data.get("agent_id"),
        "policy_version": data.get("policy_version"),
        "signing_public_key": data.get("signing_public_key"),
        "state_dir": str(Path(args.state_dir).resolve()),
    }, indent=2))
    return 0


def cmd_run(args) -> int:
    ident = {}
    ident_path = Path(args.state_dir) / "identity.json"
    if ident_path.is_file():
        try:
            ident = json.loads(ident_path.read_text(encoding="utf-8"))
        except ValueError:
            ident = {}
    api = args.api or ident.get("api_base") or os.environ.get("AVDS_API", "")
    if not api:
        print("error: --api is required for run", file=sys.stderr)
        return 2
    plat = build_platform(args)
    agent = AVDSAgent(args.state_dir, plat, transport=HttpTransport(api), agent_version=args.agent_version)
    if args.once:
        out = agent.run_once()
        print(json.dumps(out, indent=2, default=str))
        return 0 if out.get("ok") else 1
    agent.run_forever(interval=args.interval, max_cycles=args.max_cycles)
    return 0


def cmd_status(args) -> int:
    root = Path(args.state_dir)
    out = {"state_dir": str(root.resolve()), "enrolled": (root / "identity.json").is_file()}
    for name in ("identity.json", "policy.json", "applied_policy.json", "versions/state.json"):
        p = root / name
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                continue
            if name == "identity.json":
                out["agent_id"] = data.get("agent_id")
                out["hostname"] = data.get("hostname")
            elif name == "policy.json":
                b = data.get("bundle", {})
                out["policy_version"] = b.get("version")
                out["policy_expires_at"] = b.get("expires_at")
            elif name == "applied_policy.json":
                out["applied_policy_version"] = data.get("policy_version")
            elif name == "versions/state.json":
                out["current_version"] = data.get("current")
                out["previous_version"] = data.get("previous")
    print(json.dumps(out, indent=2))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="avds_agent")
    p.add_argument("--state-dir", default=str(default_state_dir()))
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp):
        sp.add_argument("--platform", choices=["linux", "windows", "simulated"], default=None)
        sp.add_argument("--simulate", action="store_true")
        sp.add_argument("--os", default=None)
        sp.add_argument("--arch", default=None)
        sp.add_argument("--hostname", default=None)
        sp.add_argument("--agent-version", default=AGENT_VERSION)

    sp = sub.add_parser("enroll")
    add_common(sp)
    sp.add_argument("--api", required=True)
    sp.add_argument("--token", required=True)
    sp.add_argument("--name", default=None)
    sp.add_argument("--group", default="default")
    sp.set_defaults(func=cmd_enroll)

    sp = sub.add_parser("run")
    add_common(sp)
    sp.add_argument("--api", default=None)
    sp.add_argument("--once", action="store_true")
    sp.add_argument("--interval", type=float, default=None)
    sp.add_argument("--max-cycles", type=int, default=0)
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("status")
    sp.set_defaults(func=cmd_status)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
