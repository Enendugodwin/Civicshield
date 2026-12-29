"""Policy store with signed ingestion.

Only signed envelopes enter the store, and every accepted version is kept so
a rollback targets a concrete, previously approved document rather than a
reconstruction.
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import Dict, List, Mapping, Optional, Tuple

from ..errors import NotFoundError, SignatureError, UnavailableError
from ..models import Policy
from ..signing import verify_envelope
from ..timeutil import utcnow


class PolicyStore:
    """Versioned, in-memory store of verified policies."""

    def __init__(self, keyring: Optional[Mapping[str, bytes]] = None) -> None:
        self._keyring: Dict[str, bytes] = dict(keyring or {})
        self._versions: Dict[str, int] = {}
        self._entries: Dict[str, List[Tuple[int, Policy]]] = {}
        self._lock = threading.RLock()

    @property
    def ingest_enabled(self) -> bool:
        return bool(self._keyring)

    def add(self, envelope: dict) -> dict:
        """Verify and store one signed policy envelope."""
        if not self.ingest_enabled:
            raise UnavailableError(
                "policy ingestion is disabled: the controller has no verification keys configured"
            )
        payload = verify_envelope(envelope, self._keyring)
        try:
            policy = Policy(payload)
        except Exception as exc:
            raise SignatureError(
                "envelope signature is valid but the policy document is invalid: {}".format(exc)
            ) from exc

        with self._lock:
            version = self._versions.get(policy.policy_id, 0) + 1
            self._versions[policy.policy_id] = version
            self._entries.setdefault(policy.policy_id, []).append((version, policy))
        return {
            "policy_id": policy.policy_id,
            "version": version,
            "state": policy.state,
            "key_id": envelope.get("key_id"),
            "requires_approval": policy.requires_approval,
        }

    def latest(self, policy_id: str) -> Policy:
        with self._lock:
            entries = self._entries.get(policy_id)
            if not entries:
                raise NotFoundError("unknown policy '{}'".format(policy_id))
            return entries[-1][1]

    def get(self, policy_id: str, version: Optional[int] = None) -> Policy:
        if version is None:
            return self.latest(policy_id)
        with self._lock:
            entries = self._entries.get(policy_id)
            if not entries:
                raise NotFoundError("unknown policy '{}'".format(policy_id))
            for number, policy in entries:
                if number == version:
                    return policy
        raise NotFoundError("policy '{}' has no version {}".format(policy_id, version))

    def version(self, policy_id: str) -> int:
        with self._lock:
            return self._versions.get(policy_id, 0)

    def summaries(self, state: Optional[str] = None, layer: Optional[str] = None) -> List[dict]:
        with self._lock:
            items = []
            for policy_id in sorted(self._entries):
                version, policy = self._entries[policy_id][-1]
                if state is not None and policy.state != state:
                    continue
                if layer is not None and layer not in policy.layers:
                    continue
                summary = policy.summary()
                summary["version"] = version
                items.append(summary)
            return items

    def active_for(self, agent_type: str, now: Optional[datetime] = None) -> List[dict]:
        """Policies an agent of ``agent_type`` should be enforcing right now."""
        reference = now or utcnow()
        with self._lock:
            selected = []
            for policy_id in sorted(self._entries):
                version, policy = self._entries[policy_id][-1]
                if policy.state != "active":
                    continue
                if policy.is_expired(reference):
                    continue
                if not policy.applies_to(agent_type):
                    continue
                selected.append(
                    {"policy_id": policy_id, "version": version, "policy": policy.to_dict()}
                )
            return selected

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
