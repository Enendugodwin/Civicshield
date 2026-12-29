"""Agent registry: who is out there, and is it still alive.

Liveness is computed from the last heartbeat, not stored as a mutable flag:
a crashed agent stops sending, and its status degrades on its own. That
matters because an agent that silently claims "online" is worse than one
that is known to be offline.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional

from ..errors import ConflictError, NotFoundError, ValidationError
from ..models import AgentInfo, Heartbeat
from ..timeutil import age_seconds, to_iso, utcnow

STATUS_ONLINE = "online"
STATUS_STALE = "stale"
STATUS_OFFLINE = "offline"


@dataclass
class AgentRecord:
    info: Dict[str, object]
    first_seen: datetime
    last_seen: datetime
    last_seq: int = -1
    heartbeats: int = 0
    policy_version: Optional[str] = None
    health: Dict[str, object] = field(default_factory=dict)

    def status(self, now: datetime, stale_after_s: float, offline_after_s: float) -> str:
        age = age_seconds(self.last_seen, now)
        if age <= stale_after_s:
            return STATUS_ONLINE
        if age <= offline_after_s:
            return STATUS_STALE
        return STATUS_OFFLINE

    def snapshot(
        self, now: datetime, stale_after_s: float, offline_after_s: float
    ) -> dict:
        return {
            "agent_id": self.info["agent_id"],
            "agent_type": self.info["agent_type"],
            "hostname": self.info["hostname"],
            "os": self.info["os"],
            "agent_version": self.info["agent_version"],
            "capabilities": list(self.info.get("capabilities", ())),
            "labels": dict(self.info.get("labels", {})),
            "status": self.status(now, stale_after_s, offline_after_s),
            "health": dict(self.health),
            "policy_version": self.policy_version,
            "last_seq": self.last_seq,
            "heartbeats": self.heartbeats,
            "first_seen": to_iso(self.first_seen),
            "last_seen": to_iso(self.last_seen),
            "age_s": round(age_seconds(self.last_seen, now), 3),
        }


class Registry:
    """Thread-safe in-memory agent registry.

    Persistence is deliberately out of scope for Milestone 1; the controller
    treats the registry as a cache that agents re-populate by re-registering
    after a restart (which the agent loop already does).
    """

    def __init__(
        self,
        stale_after_s: float = 120.0,
        offline_after_s: float = 600.0,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        if stale_after_s <= 0 or offline_after_s <= stale_after_s:
            raise ValidationError(
                ["thresholds must satisfy 0 < stale_after_s < offline_after_s"]
            )
        self.stale_after_s = float(stale_after_s)
        self.offline_after_s = float(offline_after_s)
        self._clock = clock
        self._records: Dict[str, AgentRecord] = {}
        self._lock = threading.RLock()

    # -- registration -------------------------------------------------
    def register(self, info: AgentInfo) -> dict:
        body = info.to_dict()
        agent_id = body["agent_id"]
        now = self._clock()

        with self._lock:
            record = self._records.get(agent_id)
            created = record is None
            if record is None:
                record = AgentRecord(info=body, first_seen=now, last_seen=now)
                self._records[agent_id] = record
            else:
                if record.info["agent_type"] != body["agent_type"]:
                    raise ConflictError(
                        "agent '{}' is registered as '{}' and cannot re-register as '{}'".format(
                            agent_id, record.info["agent_type"], body["agent_type"]
                        )
                    )
                record.info = body
                record.last_seen = now

            return {
                "agent_id": agent_id,
                "agent_type": body["agent_type"],
                "registered": created,
                "server_time": to_iso(now),
                "stale_after_s": self.stale_after_s,
                "offline_after_s": self.offline_after_s,
            }

    # -- heartbeat ----------------------------------------------------
    def heartbeat(self, agent_id: str, beat: Heartbeat) -> dict:
        body = beat.to_dict()
        if body["agent_id"] != agent_id:
            raise ValidationError(
                ["agent_id in body does not match the agent_id in the path"]
            )
        now = self._clock()

        with self._lock:
            record = self._records.get(agent_id)
            if record is None:
                raise NotFoundError(
                    "agent '{}' is not registered; register before sending heartbeats".format(
                        agent_id
                    )
                )
            if record.info["agent_type"] != body["agent_type"]:
                raise ConflictError(
                    "agent '{}' is registered as '{}' but sent a '{}' heartbeat".format(
                        agent_id, record.info["agent_type"], body["agent_type"]
                    )
                )

            duplicate = body["seq"] <= record.last_seq
            gap = 0 if duplicate else body["seq"] - (record.last_seq + 1)

            record.last_seen = now
            if not duplicate:
                record.last_seq = body["seq"]
                record.heartbeats += 1
                record.policy_version = body.get("policy_version")
                record.health = dict(body.get("health", {}))

            return {
                "agent_id": agent_id,
                "accepted_at": to_iso(now),
                "status": record.status(now, self.stale_after_s, self.offline_after_s),
                "duplicate": duplicate,
                "gap": gap,
            }

    # -- queries ------------------------------------------------------
    def snapshot(self) -> List[dict]:
        now = self._clock()
        with self._lock:
            return [
                record.snapshot(now, self.stale_after_s, self.offline_after_s)
                for record in sorted(self._records.values(), key=lambda r: str(r.info["agent_id"]))
            ]

    def get(self, agent_id: str) -> dict:
        now = self._clock()
        with self._lock:
            record = self._records.get(agent_id)
            if record is None:
                raise NotFoundError("unknown agent '{}'".format(agent_id))
            return record.snapshot(now, self.stale_after_s, self.offline_after_s)

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)
