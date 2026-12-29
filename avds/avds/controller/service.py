"""Controller application layer.

Framework-agnostic on purpose: the HTTP server in ``server.py`` is a thin
adapter, so the same operations can later be exposed over gRPC or driven
directly from tests.
"""

from __future__ import annotations

from datetime import datetime
from typing import Callable, List, Optional

from .. import SCHEMA_VERSION, __version__
from ..errors import ValidationError
from ..models import AgentInfo, Heartbeat, load_schema, schema_names
from ..timeutil import to_iso, utcnow
from .registry import Registry
from .store import PolicyStore

OPEN_PATHS = frozenset({"healthz", "meta"})


class ControllerService:
    """Registration, heartbeats, and policy distribution."""

    def __init__(
        self,
        registry: Optional[Registry] = None,
        store: Optional[PolicyStore] = None,
        heartbeat_interval_s: float = 30.0,
        clock: Callable[[], datetime] = utcnow,
        version: str = __version__,
    ) -> None:
        self.registry = registry if registry is not None else Registry()
        self.store = store if store is not None else PolicyStore()
        self.heartbeat_interval_s = float(heartbeat_interval_s)
        self._clock = clock
        self.version = version

    # -- agents -------------------------------------------------------
    def register(self, body: dict) -> dict:
        info = AgentInfo(body)
        response = self.registry.register(info)
        response["heartbeat_interval_s"] = self.heartbeat_interval_s
        return response

    def heartbeat(self, agent_id: str, body: dict) -> dict:
        beat = Heartbeat(body)
        ack = self.registry.heartbeat(agent_id, beat)
        ack["next_heartbeat_s"] = self.heartbeat_interval_s
        ack["current_policy_version"] = self.policy_version_for(beat.agent_type)
        ack["policy_update_available"] = (
            beat.policy_version != ack["current_policy_version"]
        )
        return ack

    def agents(self) -> List[dict]:
        return self.registry.snapshot()

    def agent(self, agent_id: str) -> dict:
        return self.registry.get(agent_id)

    # -- policies -----------------------------------------------------
    def add_policy(self, envelope: dict) -> dict:
        result = self.store.add(envelope)
        result["ingested_at"] = to_iso(self._clock())
        return result

    def policy(self, policy_id: str, version: Optional[int] = None) -> dict:
        return self.store.get(policy_id, version).to_dict()

    def policies(self, agent_type: Optional[str] = None, state: Optional[str] = None) -> dict:
        if agent_type is not None:
            if agent_type not in ("network", "endpoint"):
                raise ValidationError(
                    ["agent_type must be 'network' or 'endpoint' when filtering policies"]
                )
            return {
                "agent_type": agent_type,
                "policy_version": self.policy_version_for(agent_type),
                "policies": self.store.active_for(agent_type, now=self._clock()),
            }
        return {"policies": self.store.summaries(state=state)}

    def policy_version_for(self, agent_type: str) -> str:
        """Opaque bundle label an agent of this type should report.

        Derived from the active policy ids and versions so it changes exactly
        when the agent's expected set changes.
        """
        active = self.store.active_for(agent_type, now=self._clock())
        if not active:
            return "empty"
        parts = ["{}@{}".format(item["policy_id"], item["version"]) for item in active]
        import hashlib

        digest = hashlib.sha256(",".join(parts).encode("utf-8")).hexdigest()[:12]
        return "bundle-{}".format(digest)

    # -- meta ---------------------------------------------------------
    def meta(self) -> dict:
        return {
            "controller_version": self.version,
            "schema_version": SCHEMA_VERSION,
            "server_time": to_iso(self._clock()),
            "heartbeat_interval_s": self.heartbeat_interval_s,
            "policy_ingest_enabled": self.store.ingest_enabled,
            "schemas": list(schema_names()),
            "agents": len(self.registry),
            "policies": len(self.store),
        }

    def schema_document(self, name: str) -> dict:
        if name not in schema_names():
            from ..errors import NotFoundError

            raise NotFoundError(
                "unknown schema '{}'; available: {}".format(name, ", ".join(schema_names()))
            )
        return load_schema(name)
