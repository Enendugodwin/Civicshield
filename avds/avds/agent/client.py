"""Agent-side client: register, heartbeat, fetch policies.

The agent is the component that touches production hosts, so the client is
deliberately dumb: it never interprets a policy, never retries into an
infinite loop without backoff, and reports failure instead of pretending to
be healthy.

Safe-fail contract (enforced by the enforcer in Milestone 4, described here):
policies are cached on disk; if the controller is unreachable the agent keeps
enforcing its last signed policy set rather than falling open.
"""

from __future__ import annotations

import json
import logging
import platform
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator, List, Optional

from .. import __version__
from ..errors import ControllerError, ValidationError
from ..jsonutil import canonical_bytes
from ..models import AGENT_TYPES, AgentInfo, Heartbeat
from ..timeutil import to_iso, utcnow

logger = logging.getLogger(__name__)


@dataclass
class AgentConfig:
    """Everything an agent needs, with no secrets baked into code."""

    controller_url: str
    agent_id: str
    agent_type: str = "endpoint"
    hostname: str = field(default_factory=socket.gethostname)
    os_name: str = field(default_factory=lambda: platform.platform()[:200])
    agent_version: str = __version__
    auth_token: Optional[str] = None
    heartbeat_interval_s: float = 30.0
    request_timeout_s: float = 10.0
    capabilities: List[str] = field(default_factory=list)
    labels: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.agent_type not in AGENT_TYPES:
            raise ValidationError(
                ["agent_type must be one of {}".format(", ".join(AGENT_TYPES))]
            )
        if not self.controller_url.startswith(("http://", "https://")):
            raise ValidationError(["controller_url must start with http:// or https://"])
        if self.heartbeat_interval_s < 0:
            raise ValidationError(["heartbeat_interval_s must be >= 0"])

    def info(self) -> AgentInfo:
        return AgentInfo.build(
            agent_id=self.agent_id,
            agent_type=self.agent_type,
            hostname=self.hostname,
            os_name=self.os_name,
            agent_version=self.agent_version,
            capabilities=self.capabilities or None,
            labels=self.labels or None,
        )


@dataclass
class RunStats:
    beats: int = 0
    errors: int = 0
    last_error: Optional[str] = None
    policy_version: Optional[str] = None


class AgentClient:
    def __init__(self, config: AgentConfig, clock=utcnow) -> None:
        self.config = config
        self._clock = clock
        self._started_at = clock()
        self._seq = 0
        self._registered = False
        self.last_registration: Optional[dict] = None
        self.last_ack: Optional[dict] = None
        self.policy_cache: List[dict] = []
        self.policy_version: Optional[str] = None

    # -- API calls ----------------------------------------------------
    def register(self) -> dict:
        response = self._request("POST", "/v1/agents", self.config.info().to_dict())
        self._registered = True
        self.last_registration = response
        logger.info("registered as %s (%s)", response.get("agent_id"), self.config.agent_type)
        return response

    def heartbeat(self) -> dict:
        now = self._clock()
        beat = Heartbeat.build(
            agent_id=self.config.agent_id,
            agent_type=self.config.agent_type,
            hostname=self.config.hostname,
            os_name=self.config.os_name,
            agent_version=self.config.agent_version,
            seq=self._seq,
            sent_at=now,
            policy_version=self.policy_version,
            health_status="ok",
            uptime_s=max(0.0, (now - self._started_at).total_seconds()),
            event_counts={"heartbeat": self._seq + 1},
            policy_ids_active=[item["policy_id"] for item in self.policy_cache],
        )
        ack = self._request(
            "POST",
            "/v1/agents/{}/heartbeat".format(self.config.agent_id),
            beat.to_dict(),
        )
        self._seq += 1
        self.last_ack = ack
        return ack

    def fetch_policies(self) -> List[dict]:
        response = self._request(
            "GET", "/v1/policies?agent_type={}".format(self.config.agent_type)
        )
        self.policy_cache = list(response.get("policies", []))
        self.policy_version = response.get("policy_version")
        return self.policy_cache

    # -- loop ---------------------------------------------------------
    def run(
        self,
        max_cycles: Optional[int] = None,
        interval: Optional[float] = None,
        stop_event: Optional[Any] = None,
    ) -> RunStats:
        """Run heartbeat cycles.

        ``max_cycles`` bounds *attempts*, not successes: if the controller is
        down the loop must not spin forever. ``stats.beats`` still counts only
        successful beats, so "3 cycles, 0 beats" is distinguishable from
        "3 cycles, 3 beats". ``interval`` overrides the configured cadence
        (tests pass 0).
        """
        delay = self.config.heartbeat_interval_s if interval is None else interval
        stats = RunStats()
        cycles = 0
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            cycles += 1
            try:
                if not self._registered:
                    self.register()
                ack = self.heartbeat()
                stats.beats += 1
                stats.last_error = None
                self.policy_version = ack.get("current_policy_version", self.policy_version)
                if ack.get("policy_update_available"):
                    logger.info(
                        "controller reports a different policy bundle; fetch deferred to enforcer"
                    )
            except ControllerError as exc:
                stats.errors += 1
                stats.last_error = "{}: {}".format(exc.code, exc.message)
                logger.warning("heartbeat failed: %s", stats.last_error)
                if exc.status in (401, 403, 404):
                    self._registered = False
            stats.policy_version = self.policy_version

            if max_cycles is not None and cycles >= max_cycles:
                break
            if delay <= 0:
                continue
            if stop_event is not None:
                if stop_event.wait(delay):
                    break
            else:
                time.sleep(delay)
        return stats

    # -- transport ----------------------------------------------------
    def _request(self, method: str, path: str, body: Optional[dict] = None) -> Any:
        url = self.config.controller_url.rstrip("/") + path
        data = None
        headers = {"Accept": "application/json", "User-Agent": "avds-agent/{}".format(__version__)}
        if body is not None:
            data = canonical_bytes(body)
            headers["Content-Type"] = "application/json"
        if self.config.auth_token:
            headers["Authorization"] = "Bearer {}".format(self.config.auth_token)

        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.config.request_timeout_s) as response:
                raw = response.read()
                return json.loads(raw.decode("utf-8")) if raw else {}
        except urllib.error.HTTPError as exc:
            code, message = "http_error", "controller returned HTTP {}".format(exc.code)
            try:
                payload = json.loads(exc.read().decode("utf-8"))
                error = payload.get("error", {})
                code = str(error.get("code", code))
                message = str(error.get("message", message))
            except Exception:  # pragma: no cover - malformed error body
                pass
            raise ControllerError(code, message, status=exc.code) from exc
        except urllib.error.URLError as exc:
            raise ControllerError(
                "transport_error", "controller unreachable: {}".format(exc.reason), status=0
            ) from exc

    @staticmethod
    def now_iso() -> str:
        return to_iso(utcnow())
