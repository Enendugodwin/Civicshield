"""Validated record types for the AVDS data model.

The JSON schemas under ``avds/schemas`` are the source of truth. These
classes are thin, validated wrappers that add:

* cross-field invariants that JSON Schema cannot express (approval rules,
  "active means tested", expiry sanity);
* canonical serialization for signing;
* small helpers used by the controller, agents and CLI.

Deliberately no silent coercion: a record is either valid or rejected with
every problem listed, because a partially-understood firewall or service
policy is worse than no policy.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .errors import ValidationError
from .jsonutil import canonical_bytes, load_json
from .timeutil import parse_iso, to_iso, utcnow
from .validation import type_name, validate

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas"
_SCHEMA_CACHE: Dict[str, dict] = {}

# Kept in sync with the schemas by tests/test_schemas.py.
POLICY_STATES: Tuple[str, ...] = (
    "draft",
    "pending_approval",
    "approved",
    "active",
    "rolled_back",
    "expired",
)
CONTROL_LAYERS: Tuple[str, ...] = ("network", "endpoint", "hybrid")
CONTROL_KINDS: Tuple[str, ...] = (
    "firewall_block",
    "waf_rule",
    "access_restrict",
    "tls_restrict",
    "service_disable",
    "policy_registry",
    "mount_restrict",
    "audit_only",
)
AGENT_TYPES: Tuple[str, ...] = ("network", "endpoint")
HEALTH_STATUSES: Tuple[str, ...] = ("ok", "degraded", "error")

#: Controls that can break a production service if applied by mistake. Those
#: must carry an explicit human approval flag before they can leave draft.
HIGH_RISK_KINDS = frozenset({"service_disable", "policy_registry", "tls_restrict"})

#: States in which a policy is considered human-approved.
APPROVED_STATES = frozenset({"approved", "active"})


def load_schema(name: str) -> dict:
    if name not in _SCHEMA_CACHE:
        path = SCHEMA_DIR / "{}.json".format(name)
        try:
            _SCHEMA_CACHE[name] = load_json(path)
        except FileNotFoundError as exc:  # pragma: no cover - packaging error
            raise ValidationError(["schema '{}' is not installed".format(name)], where="schema")
    return _SCHEMA_CACHE[name]


def schema_names() -> Tuple[str, ...]:
    return tuple(sorted(path.stem for path in SCHEMA_DIR.glob("*.json")))


def control_schema() -> dict:
    """The control subschema, taken from the policy schema (single source)."""
    return load_schema("policy")["properties"]["controls"]["items"]


def _require_object(data: Any, where: str) -> dict:
    if not isinstance(data, dict):
        raise ValidationError(
            ["$: expected type object, got {}".format(type_name(data))], where=where
        )
    return data


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


class Control:
    """One enforcement action inside a policy."""

    __slots__ = ("data",)

    def __init__(self, data: dict) -> None:
        errors = validate(data, control_schema())
        if errors:
            raise ValidationError(errors, where="control")
        self.data = copy.deepcopy(data)

    @property
    def control_id(self) -> str:
        return self.data["control_id"]

    @property
    def layer(self) -> str:
        return self.data["layer"]

    @property
    def kind(self) -> str:
        return self.data["kind"]

    @property
    def spec(self) -> dict:
        return self.data["spec"]

    @property
    def fail_mode(self) -> str:
        return self.data.get("fail_mode", "enforce")

    @property
    def requires_approval(self) -> bool:
        return bool(self.data.get("requires_approval", False))

    @property
    def needs_human_approval(self) -> bool:
        """True when the control is risky enough to demand an explicit flag."""
        return self.requires_approval or self.kind in HIGH_RISK_KINDS

    def applies_to(self, agent_type: str) -> bool:
        return self.layer == "hybrid" or self.layer == agent_type

    def to_dict(self) -> dict:
        return copy.deepcopy(self.data)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Control) and self.data == other.data

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "Control({}, {}, {})".format(self.control_id, self.layer, self.kind)


class Policy:
    """A validated compensating-control policy document."""

    __slots__ = ("data",)

    def __init__(self, data: dict) -> None:
        _require_object(data, "policy")
        errors = policy_errors(data)
        if errors:
            raise ValidationError(errors, where="policy")
        self.data = copy.deepcopy(data)

    # -- constructors -------------------------------------------------
    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        return cls(data)

    @classmethod
    def load(cls, path: Any) -> "Policy":
        return cls(load_json(path))

    # -- identity -----------------------------------------------------
    @property
    def policy_id(self) -> str:
        return self.data["policy_id"]

    @property
    def title(self) -> str:
        return self.data["title"]

    @property
    def cve_ids(self) -> Tuple[str, ...]:
        return tuple(self.data["cve_ids"])

    @property
    def attack_vector(self) -> str:
        return self.data["attack_vector"]

    @property
    def controls(self) -> Tuple[Control, ...]:
        return tuple(Control(item) for item in self.data["controls"])

    @property
    def layers(self) -> Tuple[str, ...]:
        seen = []
        for control in self.controls:
            if control.layer not in seen:
                seen.append(control.layer)
        return tuple(seen)

    @property
    def controls_for(self) -> Dict[str, Tuple[Control, ...]]:
        grouped: Dict[str, List[Control]] = {}
        for control in self.controls:
            grouped.setdefault(control.layer, []).append(control)
        return {layer: tuple(items) for layer, items in grouped.items()}

    # -- lifecycle ----------------------------------------------------
    @property
    def state(self) -> str:
        return self.data["lifecycle"]["state"]

    @property
    def created_at(self) -> datetime:
        return parse_iso(self.data["lifecycle"]["created_at"])

    @property
    def expires_at(self) -> Optional[datetime]:
        raw = self.data["lifecycle"].get("expires_at")
        return parse_iso(raw) if raw else None

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        expiry = self.expires_at
        if expiry is None:
            return False
        return (now or utcnow()) >= expiry

    @property
    def requires_approval(self) -> bool:
        return any(control.needs_human_approval for control in self.controls)

    def with_state(
        self,
        state: str,
        actor: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> "Policy":
        """Return a copy in ``state``, stamping ``updated_at``/``approved_by``."""
        if state not in POLICY_STATES:
            raise ValidationError(["lifecycle.state: unknown state '{}'".format(state)])
        data = copy.deepcopy(self.data)
        lifecycle = data["lifecycle"]
        lifecycle["state"] = state
        lifecycle["updated_at"] = to_iso(now or utcnow())
        if state in APPROVED_STATES and actor:
            lifecycle["approved_by"] = actor
        return Policy(data)

    # -- distribution -------------------------------------------------
    def applies_to(self, agent_type: str) -> bool:
        return any(control.applies_to(agent_type) for control in self.controls)

    def summary(self) -> dict:
        return {
            "policy_id": self.policy_id,
            "title": self.title,
            "state": self.state,
            "cve_ids": list(self.cve_ids),
            "attack_vector": self.attack_vector,
            "layers": list(self.layers),
            "requires_approval": self.requires_approval,
            "expired": self.is_expired(),
        }

    # -- serialization ------------------------------------------------
    def to_dict(self) -> dict:
        return copy.deepcopy(self.data)

    def to_json(self, indent: int = 2) -> str:
        import json

        return json.dumps(self.data, indent=indent, ensure_ascii=False) + "\n"

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.data)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Policy) and self.data == other.data

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "Policy({}, state={})".format(self.policy_id, self.state)


def policy_errors(data: Any) -> List[str]:
    """Schema + cross-field validation for a policy document."""
    if not isinstance(data, dict):
        return ["$: expected type object, got {}".format(type_name(data))]
    errors = validate(data, load_schema("policy"))
    if errors:
        return errors
    return _policy_cross_field_errors(data)


def _policy_cross_field_errors(data: dict) -> List[str]:
    errors: List[str] = []
    lifecycle = data["lifecycle"]
    state = lifecycle["state"]

    for index, control in enumerate(data["controls"]):
        kind = control["kind"]
        approved = bool(control.get("requires_approval", False))
        if kind in HIGH_RISK_KINDS and not approved:
            errors.append(
                "controls[{}]: '{}' is high risk and must set requires_approval=true".format(
                    index, kind
                )
            )
        if control.get("fail_mode") == "monitor" and not control.get("rationale"):
            errors.append(
                "controls[{}]: monitor-mode controls need a rationale explaining the staged rollout".format(
                    index
                )
            )

    if state in APPROVED_STATES and not lifecycle.get("approved_by"):
        errors.append(
            "lifecycle.approved_by: required when state is '{}'".format(state)
        )

    if state == "active" and data["validation"]["status"] != "passed":
        errors.append(
            "validation.status: must be 'passed' before a policy can be 'active' "
            "(a control is not deployed until a test proved it works)"
        )

    expires_raw = lifecycle.get("expires_at")
    if expires_raw:
        try:
            if parse_iso(expires_raw) <= parse_iso(lifecycle["created_at"]):
                errors.append("lifecycle.expires_at: must be after created_at")
        except ValueError:
            pass  # the schema already reported the format problem

    return errors


def make_policy_id(cve_ids: Sequence[str], slug: str) -> str:
    """Build a schema-valid, stable policy id such as ``cve-2025-59287-wsus``."""
    if not cve_ids:
        raise ValidationError(["at least one CVE id is required to build a policy id"])
    raw = "{}-{}".format(cve_ids[0], slug)
    cleaned = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    if len(cleaned) > 64:
        cleaned = cleaned[:64].rstrip("-.")
    if len(cleaned) < 3:
        raise ValidationError(["policy id '{}' is too short".format(cleaned)])
    return cleaned


# ---------------------------------------------------------------------------
# Agent registration and heartbeat
# ---------------------------------------------------------------------------


class AgentInfo:
    """Registration record for a network or endpoint agent."""

    __slots__ = ("data",)

    def __init__(self, data: dict) -> None:
        _require_object(data, "agent")
        errors = validate(data, load_schema("agent_info"))
        if errors:
            raise ValidationError(errors, where="agent")
        self.data = copy.deepcopy(data)

    @classmethod
    def build(
        cls,
        *,
        agent_id: str,
        agent_type: str,
        hostname: str,
        os_name: str,
        agent_version: str,
        capabilities: Optional[Iterable[str]] = None,
        labels: Optional[Dict[str, str]] = None,
    ) -> "AgentInfo":
        from . import SCHEMA_VERSION

        payload: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "agent_id": agent_id,
            "agent_type": agent_type,
            "hostname": hostname,
            "os": os_name,
            "agent_version": agent_version,
        }
        if capabilities is not None:
            payload["capabilities"] = list(capabilities)
        if labels:
            payload["labels"] = dict(labels)
        return cls(payload)

    @property
    def agent_id(self) -> str:
        return self.data["agent_id"]

    @property
    def agent_type(self) -> str:
        return self.data["agent_type"]

    @property
    def hostname(self) -> str:
        return self.data["hostname"]

    @property
    def capabilities(self) -> Tuple[str, ...]:
        return tuple(self.data.get("capabilities", ()))

    def to_dict(self) -> dict:
        return copy.deepcopy(self.data)


class Heartbeat:
    """Periodic liveness plus minimal telemetry."""

    __slots__ = ("data",)

    def __init__(self, data: dict) -> None:
        _require_object(data, "heartbeat")
        errors = validate(data, load_schema("heartbeat"))
        if errors:
            raise ValidationError(errors, where="heartbeat")
        self.data = copy.deepcopy(data)

    @classmethod
    def build(
        cls,
        *,
        agent_id: str,
        agent_type: str,
        hostname: str,
        os_name: str,
        agent_version: str,
        seq: int,
        sent_at: Optional[datetime] = None,
        policy_version: Optional[str] = None,
        health_status: str = "ok",
        uptime_s: Optional[float] = None,
        last_policy_apply: Optional[datetime] = None,
        notes: str = "",
        event_counts: Optional[Dict[str, int]] = None,
        policy_ids_active: Optional[Iterable[str]] = None,
    ) -> "Heartbeat":
        from . import SCHEMA_VERSION

        health: Dict[str, Any] = {"status": health_status}
        if uptime_s is not None:
            health["uptime_s"] = float(uptime_s)
        if last_policy_apply is not None:
            health["last_policy_apply"] = to_iso(last_policy_apply)
        if notes:
            health["notes"] = notes

        payload: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "agent_id": agent_id,
            "agent_type": agent_type,
            "hostname": hostname,
            "os": os_name,
            "agent_version": agent_version,
            "seq": seq,
            "sent_at": to_iso(sent_at or utcnow()),
            "policy_version": policy_version,
            "health": health,
        }
        telemetry: Dict[str, Any] = {}
        if event_counts:
            telemetry["event_counts"] = {str(k): int(v) for k, v in event_counts.items()}
        if policy_ids_active:
            telemetry["policy_ids_active"] = list(policy_ids_active)
        if telemetry:
            payload["telemetry"] = telemetry
        return cls(payload)

    @property
    def agent_id(self) -> str:
        return self.data["agent_id"]

    @property
    def agent_type(self) -> str:
        return self.data["agent_type"]

    @property
    def seq(self) -> int:
        return self.data["seq"]

    @property
    def health_status(self) -> str:
        return self.data["health"]["status"]

    @property
    def policy_version(self) -> Optional[str]:
        return self.data.get("policy_version")

    def to_dict(self) -> dict:
        return copy.deepcopy(self.data)
