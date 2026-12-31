"""Command-line interface.

    python -m avds controller --port 8081
    python -m avds agent --controller-url http://127.0.0.1:8081 --agent-id lab-net-01 --type network --once
    python -m avds validate examples/policy.wsus.example.json
    python -m avds sign policy.json --key-id lab-2026-01 --key-env AVDS_SIGNING_KEY -o policy.envelope.json
    python -m avds verify policy.envelope.json --keys-env AVDS_POLICY_KEYS
    python -m avds schema policy

Secrets are read from environment variables by name; they are never accepted
as literal command-line values (which would land in shell history and process
listings).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import timedelta
from typing import Any, Dict, List, Optional

from . import SCHEMA_VERSION, __version__
from .agent.client import AgentClient, AgentConfig
from .controller.server import ControllerServer
from .controller.service import ControllerService
from .controller.store import PolicyStore
from .errors import AvdsError, ValidationError
from .jsonutil import dump_json, load_json
from .models import AgentInfo, Heartbeat, Policy, load_schema, policy_errors, schema_names
from .signing import build_envelope, keyring_from_mapping, verify_envelope
from .models import APPROVED_STATES
from .timeutil import parse_iso, to_iso, utcnow
from .validation import validate


class _UsageError(Exception):
    pass


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _load_config(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    try:
        data = load_json(path)
    except FileNotFoundError:
        raise _UsageError("config file not found: {}".format(path))
    except json.JSONDecodeError as exc:
        raise _UsageError("config file is not valid JSON: {}".format(exc))
    if not isinstance(data, dict):
        raise _UsageError("config file must contain a JSON object")
    return data


def _setting(args: argparse.Namespace, section: str, key: str, default: Any = None) -> Any:
    explicit = getattr(args, key, None)
    if explicit is not None:
        return explicit
    config = getattr(args, "_config", {}) or {}
    return config.get(section, {}).get(key, default)


def _secret(env_name: Optional[str], what: str) -> Optional[str]:
    if not env_name:
        return None
    value = os.environ.get(env_name)
    if not value:
        raise _UsageError(
            "{} not found in environment variable {}".format(what, env_name)
        )
    return value


def _keyring(keys_env: Optional[str], key_env: Optional[str], key_id: Optional[str]) -> Dict[str, bytes]:
    if keys_env:
        raw = _secret(keys_env, "signing keyring")
        try:
            mapping = json.loads(raw or "{}")
        except json.JSONDecodeError as exc:
            raise _UsageError("{} must contain a JSON object: {}".format(keys_env, exc))
        if not isinstance(mapping, dict):
            raise _UsageError("{} must contain a JSON object".format(keys_env))
        return keyring_from_mapping(mapping)
    if key_env:
        if not key_id:
            raise _UsageError("--key-id is required with --key-env")
        return {key_id: (_secret(key_env, "signing key") or "").encode("utf-8")}
    return {}


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_controller(args: argparse.Namespace) -> int:
    keyring: Dict[str, bytes] = {}
    keys_env = _setting(args, "controller", "policy_keys_env")
    if keys_env:
        keyring = _keyring(keys_env, None, None)

    service = ControllerService(
        store=PolicyStore(keyring),
        heartbeat_interval_s=float(_setting(args, "controller", "heartbeat_interval_s", 30.0)),
    )
    token_env = _setting(args, "controller", "token_env")
    token = _secret(token_env, "controller auth token") if token_env else None

    server = ControllerServer(
        service=service,
        host=str(_setting(args, "controller", "host", "127.0.0.1")),
        port=int(_setting(args, "controller", "port", 8081)),
        auth_token=token,
        max_body=int(_setting(args, "controller", "max_body", 65536)),
    )
    port = server.start()
    mode = "bearer token required" if token else "loopback-only, anonymous"
    print(
        "AVDS controller {} listening on http://{}:{}  (auth: {}; policy ingest: {})".format(
            __version__,
            server.host,
            port,
            mode,
            "enabled" if service.store.ingest_enabled else "disabled",
        )
    )
    try:
        server.wait()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.stop()
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    token_env = _setting(args, "agent", "token_env")
    token = _secret(token_env, "agent auth token") if token_env else None
    interval = _setting(args, "agent", "heartbeat_interval_s", 30.0)
    config = AgentConfig(
        controller_url=str(_setting(args, "agent", "controller_url", "http://127.0.0.1:8081")),
        agent_id=str(_setting(args, "agent", "agent_id", "lab-agent-01")),
        agent_type=str(_setting(args, "agent", "agent_type", args.type or "endpoint")),
        auth_token=token,
        heartbeat_interval_s=float(0 if args.once else interval),
    )
    client = AgentClient(config)

    if args.once:
        registration = client.register()
        ack = client.heartbeat()
        policies = client.fetch_policies()
        print(
            dump_json(
                {
                    "registration": registration,
                    "ack": ack,
                    "policies": policies,
                    "enforced": "nothing (Milestone 1: no enforcer yet)",
                }
            )
        )
        return 0

    print("AVDS agent {} ({}) -> {}".format(config.agent_id, config.agent_type, config.controller_url))
    try:
        stats = client.run(max_cycles=args.max_cycles)
    except KeyboardInterrupt:
        print("\nstopped")
        return 0
    print(
        "beats={} errors={} last_error={} policy_version={}".format(
            stats.beats, stats.errors, stats.last_error, stats.policy_version
        )
    )
    return 0 if stats.errors == 0 else 1


_DOCUMENT_KINDS = ("auto", "policy", "heartbeat", "agent", "envelope")


def _detect_kind(document: Any) -> str:
    if not isinstance(document, dict):
        return "policy"
    if "signature" in document and "payload" in document:
        return "envelope"
    if "seq" in document and "health" in document:
        return "heartbeat"
    if "agent_type" in document and "seq" not in document:
        return "agent"
    return "policy"


def cmd_expiring(args: argparse.Namespace) -> int:
    """Read full policies or the wrapped entries in an agent bundle."""
    try:
        now = parse_iso(args.at) if args.at is not None else utcnow()
        if args.days <= 0:
            raise ValueError("--days must be positive")
        end = now + timedelta(days=args.days)
        bundle = load_json(args.path)
    except (ValueError, OverflowError) as exc:
        raise _UsageError(str(exc)) from exc

    entries = bundle.get("policies") if isinstance(bundle, dict) else bundle
    if not isinstance(entries, list):
        raise _UsageError("expected an array or a bundle with a policies array")
    rows = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise _UsageError("expected a policy object")
        policy = Policy.from_dict(entry.get("policy", entry))
        if policy.policy_id in seen:
            raise _UsageError("duplicate policy_id in bundle: {}".format(policy.policy_id))
        seen.add(policy.policy_id)
        expiry = policy.expires_at
        if policy.state in APPROVED_STATES and expiry and now < expiry <= end:
            rows.append({"policy_id": policy.policy_id, "state": policy.state, "expires_at": to_iso(expiry)})
    rows.sort(key=lambda row: (row["expires_at"], row["policy_id"]))
    if args.json:
        print(json.dumps({"as_of": to_iso(now), "through": to_iso(end), "policies": rows}))
    elif not rows:
        print("No policies expiring through {}".format(to_iso(end)))
    else:
        print("EXPIRES (UTC)         STATE     POLICY")
        for row in rows:
            print("{expires_at}  {state:<9} {policy_id}".format(**row))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    path = args.path
    try:
        document = load_json(path)
    except FileNotFoundError:
        raise _UsageError("file not found: {}".format(path))
    except json.JSONDecodeError as exc:
        if args.json:
            print(json.dumps({"path": path, "valid": False, "errors": [str(exc)], "kind": None}))
            return 1
        print("INVALID {}: not valid JSON: {}".format(path, exc), file=sys.stderr)
        return 1

    kind = _detect_kind(document) if args.kind == "auto" else args.kind
    if kind == "policy":
        problems = policy_errors(document)
    elif kind == "envelope":
        problems = validate(document, load_schema("envelope"))
    elif kind == "heartbeat":
        problems = validate(document, load_schema("heartbeat"))
    elif kind == "agent":
        problems = validate(document, load_schema("agent_info"))
    else:  # pragma: no cover - argparse restricts choices
        raise _UsageError("unknown document kind '{}'".format(kind))

    if args.json:
        print(json.dumps({"path": path, "valid": not problems, "errors": problems, "kind": kind}))
        return int(bool(problems))
    if problems:
        print("INVALID {} ({}):".format(path, kind), file=sys.stderr)
        for problem in problems:
            print("  - {}".format(problem), file=sys.stderr)
        return 1
    print("OK {} ({})".format(path, kind))
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    if not args.key_env:
        raise _UsageError("--key-env is required")
    secret = _secret(args.key_env, "signing key")
    from .signing import HmacSigner

    signer = HmacSigner((secret or "").encode("utf-8"), args.key_id)
    payload = load_json(args.path)
    envelope = build_envelope(payload, signer)
    if args.output:
        dump_json(envelope, args.output)
        print("signed {} -> {}".format(args.path, args.output))
    else:
        sys.stdout.write(dump_json(envelope))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    keyring = _keyring(args.keys_env, args.key_env, args.key_id)
    if not keyring:
        raise _UsageError("provide --keys-env or --key-env/--key-id")
    envelope = load_json(args.path)
    payload = verify_envelope(envelope, keyring)
    print("SIGNATURE OK key={} policy_id={}".format(envelope["key_id"], payload.get("policy_id")))
    return 0


def cmd_schema(args: argparse.Namespace) -> int:
    if args.name == "list":
        if args.json:
            print(json.dumps({"schemas": schema_names()}))
            return 0
        for name in schema_names():
            print(name)
        return 0
    if args.name not in schema_names():
        raise _UsageError(
            "unknown schema '{}'; available: {}".format(args.name, ", ".join(schema_names()))
        )
    sys.stdout.write(dump_json(load_schema(args.name)))
    return 0


def cmd_version(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps({"version": __version__, "schema_version": SCHEMA_VERSION}))
        return 0
    print("avds {} (data model {})".format(__version__, SCHEMA_VERSION))
    return 0


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="avds",
        description="Adaptive Vulnerability Defense System - controller and agents. "
        "Compensating controls only; patching remains the fix.",
    )
    parser.add_argument("--config", help="path to a JSON config file (no secrets inside)")
    parser.add_argument("--verbose", action="store_true", help="debug logging")
    parser.add_argument("--json", action="store_true", help="JSON output for version, validate and schema")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("controller", help="run the central controller")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.add_argument("--token-env", dest="token_env", help="env var holding the bearer token")
    p.add_argument(
        "--policy-keys-env",
        dest="policy_keys_env",
        help='env var holding JSON {"key_id": "secret"} used to verify policy envelopes',
    )
    p.set_defaults(func=cmd_controller)

    p = sub.add_parser("agent", help="run a network or endpoint agent")
    p.add_argument("--controller-url")
    p.add_argument("--agent-id")
    p.add_argument("--type", choices=["network", "endpoint"])
    p.add_argument("--token-env", dest="token_env")
    p.add_argument("--once", action="store_true", help="register, beat once, print result, exit")
    p.add_argument(
        "--max-cycles",
        dest="max_cycles",
        type=int,
        help="stop after this many heartbeat attempts",
    )
    p.set_defaults(func=cmd_agent)

    policy = sub.add_parser("policy", help="inspect policy bundles")
    commands = policy.add_subparsers(dest="action", required=True)
    p = commands.add_parser("expiring", help="list upcoming active and approved policy expirations")
    p.add_argument("path", help="JSON file containing full policies")
    p.add_argument("--at", help="reference timestamp (default: now)")
    p.add_argument("--days", type=int, default=7, help="look ahead this many days (default: 7)")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="emit a JSON report")
    p.set_defaults(func=cmd_expiring)

    p = sub.add_parser("validate", help="validate a JSON document against an AVDS schema")
    p.add_argument("path")
    p.add_argument("--kind", choices=_DOCUMENT_KINDS, default="auto")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("sign", help="wrap a policy document in a signed envelope")
    p.add_argument("path")
    p.add_argument("--key-id", dest="key_id", required=True)
    p.add_argument("--key-env", dest="key_env", required=True)
    p.add_argument("-o", "--output", dest="output")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("verify", help="verify a signed envelope")
    p.add_argument("path")
    p.add_argument("--keys-env", dest="keys_env")
    p.add_argument("--key-env", dest="key_env")
    p.add_argument("--key-id", dest="key_id")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("schema", help="print a shipped schema, or 'list'")
    p.add_argument("name")
    p.set_defaults(func=cmd_schema)

    p = sub.add_parser("version", help="print the AVDS version")
    p.set_defaults(func=cmd_version)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        if args.json and args.command not in ("validate", "version", "schema", "policy"):
            raise _UsageError("--json supports validate, version, schema and policy")
        args._config = _load_config(args.config)
        return int(args.func(args) or 0)
    except _UsageError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
    except AvdsError as exc:
        print("error: {}".format(exc.message), file=sys.stderr)
        for detail in exc.details[:10]:
            print("  - {}".format(detail), file=sys.stderr)
        return 2
    except (FileNotFoundError, PermissionError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2
