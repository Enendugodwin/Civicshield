"""AVDS agent core: enrollment, outbound HTTPS polling, signed policy, jobs."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import crypto
from .platforms.base import BasePlatform, PrivilegedHelper
from .spec import (
    AGENT_VERSION, DEFAULT_CONFIG, JOB_TYPES, MODULE_REGISTRY,
    SENSITIVE_JOB_TYPES, compare_versions, default_modules_for,
    effective_config, job_module, module_supports, normalize_os,
    validate_config, validate_job_params, valid_version,
)
from .store import LocalStore
from .updater import UpdateManager

IDENTITY_FILE = "identity.json"
POLICY_FILE = "policy.json"
POLICY_PREV_FILE = "policy_prev.json"
APPLIED_FILE = "applied_policy.json"
PROCESSED_FILE = "processed_jobs.json"
PENDING_RESULTS_FILE = "pending_results.json"


class AgentError(Exception):
    pass


class EnrollmentError(AgentError):
    pass


class TransportError(OSError):
    pass


class HttpTransport:
    """Outbound-only HTTPS transport (stdlib urllib). No inbound listener."""

    def __init__(self, api_base: str, timeout: float = 20.0):
        parsed = urllib.parse.urlparse(api_base or "")
        if parsed.scheme not in ("https", "http"):
            raise ValueError("api_base must be an http(s) URL")
        if parsed.scheme == "http" and (parsed.hostname not in ("127.0.0.1", "localhost", "::1")):
            raise ValueError("AVDS transport requires HTTPS except for localhost development")
        self.api_base = (api_base or "").rstrip("/")
        self.timeout = timeout

    def __call__(self, method: str, path: str, body: bytes = b"",
                 headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], bytes]:
        url = self.api_base + path
        hdrs = dict(headers or {})
        req = urllib.request.Request(url, data=(body if method.upper() not in ("GET", "HEAD") else None),
                                     headers=hdrs, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            try:
                content = exc.read()
            except Exception:  # noqa: BLE001
                content = b""
            return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, content
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TransportError(f"transport: {type(exc).__name__}") from exc


class AVDSAgent:
    """Centrally managed AVDS agent core.

    Capabilities are compiled modules registered in ``spec.MODULE_REGISTRY``;
    administrators can enable/disable them via signed policy. Jobs are strictly
    typed, allowlisted and never shell commands. Updates are signed and staged
    with automatic rollback.
    """

    def __init__(self, state_dir: str | Path, platform: BasePlatform,
                 transport: Optional[Callable] = None, api_base: Optional[str] = None,
                 agent_version: str = AGENT_VERSION,
                 public_key_b64: Optional[str] = None,
                 hooks: Optional[Dict[str, Any]] = None):
        self.store = LocalStore(state_dir)
        self.platform = platform
        try:
            self.platform.state_dir = str(self.store.root)
        except Exception:  # noqa: BLE001
            pass
        self.transport = transport or HttpTransport(api_base or "")
        self._hooks = hooks or {}
        self.fail_activation_versions = set(self._hooks.get("fail_activation_versions", []))
        self.updater = UpdateManager(self.store)
        self.updater.ensure_initial(agent_version)
        self.helper = PrivilegedHelper(self.store.path("enforcement_state.json"))
        self.processed_jobs: Dict[str, Any] = self.store.read_json(PROCESSED_FILE, {}) or {}
        self.pending_results: List[Dict[str, Any]] = self.store.read_json(PENDING_RESULTS_FILE, []) or []
        self.telemetry_buffer: List[Dict[str, Any]] = []
        self.offline = False
        self.disconnected_at: Optional[float] = None
        self.uninstalled = False
        self.last_heartbeat: Dict[str, Any] = {}
        self._clock_state_file = "clock_offset.json"
        self._server_time_offset = 0.0
        try:
            clock_state = self.store.read_json(self._clock_state_file, {}) or {}
            self._server_time_offset = float(clock_state.get("offset_seconds") or 0.0)
        except Exception:  # noqa: BLE001
            self._server_time_offset = 0.0
        self._pinned_public_key = public_key_b64 or self._identity().get("signing_public_key")

    # ------------------------------------------------------------------ state
    def _identity(self) -> Dict[str, Any]:
        return self.store.read_json(IDENTITY_FILE, {}) or {}

    @property
    def enrolled(self) -> bool:
        ident = self._identity()
        return bool(ident.get("agent_id") and ident.get("private_key_pem"))

    @property
    def agent_id(self) -> str:
        return str(self._identity().get("agent_id") or "")

    @property
    def current_version(self) -> str:
        return self.updater.current_version

    @property
    def pinned_public_key(self) -> str:
        if self._pinned_public_key:
            return self._pinned_public_key
        return str(self._identity().get("signing_public_key") or "")

    def _private_key(self) -> Ed25519PrivateKey:
        pem = self._identity().get("private_key_pem")
        if not pem:
            raise AgentError("agent is not enrolled")
        return crypto.load_private_key_pem(pem.encode("utf-8"))

    def _now(self) -> float:
        return time.time() + self._server_time_offset

    def _set_time_offset(self, offset: float) -> None:
        try:
            self._server_time_offset = float(offset)
            self.store.write_json(self._clock_state_file, {
                "offset_seconds": round(self._server_time_offset, 3),
                "synced_at": time.time(),
                "server_time": round(self._now(), 3),
            })
        except Exception:  # noqa: BLE001
            pass

    def _sync_server_time(self) -> bool:
        """Fetch the public server clock and persist the correction offset."""
        try:
            status, _hdrs, content = self._raw_transport(
                "GET", "/api/avds/agent/time", b"", {"Content-Type": "application/json"})
            if status == 200:
                data = json.loads(content.decode("utf-8") or "{}")
                if isinstance(data, dict) and data.get("server_time"):
                    self._set_time_offset(float(data["server_time"]) - time.time())
                    return True
        except Exception:  # noqa: BLE001
            pass
        return False

    def _add_telemetry(self, level: str, kind: str, message: str, data: Any = None) -> None:
        self.telemetry_buffer.append({
            "ts": time.time(), "level": level, "kind": kind,
            "message": str(message)[:500], "data": data if data is not None else {},
        })
        del self.telemetry_buffer[:-100]

    def drain_telemetry(self) -> List[Dict[str, Any]]:
        out = list(self.telemetry_buffer)
        self.telemetry_buffer.clear()
        return out

    # ------------------------------------------------------------- enrollment
    def enroll(self, token: str, name: Optional[str] = None,
               group_name: str = "default") -> Dict[str, Any]:
        """Exchange a short-lived enrollment token for a per-agent Ed25519 identity."""
        private_key = crypto.generate_private_key()
        pub = crypto.private_public_b64(private_key)
        body = {
            "token": token,
            "hostname": self.platform.hostname,
            "name": name or self.platform.hostname,
            "os": normalize_os(self.platform.os_name),
            "arch": self.platform.arch,
            "agent_version": self.current_version,
            "group_name": group_name,
            "public_key": pub,
            "modules": {
                mid: module_supports(mod, self.platform.os_name, self.platform.arch, self.current_version)
                for mid, mod in MODULE_REGISTRY.items()
            },
        }
        raw = crypto.canonical_json(body)
        status, _hdrs, content = self._raw_transport("POST", "/api/avds/agent/enroll", raw,
                                                     {"Content-Type": "application/json"})
        try:
            data = json.loads(content.decode("utf-8") or "{}")
        except ValueError:
            data = {}
        if status != 200:
            detail = data.get("detail") if isinstance(data, dict) else None
            raise EnrollmentError(f"enrollment failed ({status}): {detail or 'invalid enrollment credentials'}")
        ident = {
            "agent_id": data["agent_id"],
            "private_key_pem": crypto.private_key_to_pem(private_key).decode("ascii"),
            "public_key": pub,
            "signing_public_key": data.get("signing_public_key", ""),
            "api_base": data.get("api_base") or getattr(self.transport, "api_base", ""),
            "hostname": self.platform.hostname,
            "name": name or self.platform.hostname,
            "group_name": group_name,
            "os": normalize_os(self.platform.os_name),
            "arch": self.platform.arch,
            "enrolled_at": time.time(),
        }
        self.store.write_json(IDENTITY_FILE, ident)
        self._pinned_public_key = data.get("signing_public_key") or self._pinned_public_key
        if data.get("server_time"):
            self._set_time_offset(float(data["server_time"]) - time.time())
        self._add_telemetry("info", "lifecycle", "agent enrolled", {"agent_id": data["agent_id"]})
        return data

    def _raw_transport(self, method: str, path: str, body: bytes, headers: Dict[str, str]):
        return self.transport(method, path, body, headers)

    def _signed_request(self, method: str, path: str, payload: Any = None) -> Tuple[int, Dict[str, str], bytes]:
        ident = self._identity()
        if not ident.get("agent_id"):
            raise AgentError("agent is not enrolled")
        if self.uninstalled:
            raise AgentError("agent is uninstalled")
        body = crypto.canonical_json(payload) if payload is not None else b""
        key = self._private_key()
        for attempt in range(2):
            ts = str(int(self._now()))
            nonce = uuid.uuid4().hex
            headers = {
                "Content-Type": "application/json",
                "X-AVDS-Agent-Id": ident["agent_id"],
                "X-AVDS-Timestamp": ts,
                "X-AVDS-Nonce": nonce,
            }
            headers["X-AVDS-Signature"] = crypto.sign_request(key, method, path, ts, nonce, body)
            status, hdrs, content = self._raw_transport(method, path, body, headers)
            if status in (401, 403):
                detail = ""
                try:
                    parsed = json.loads(content.decode("utf-8") or "{}")
                    detail = str(parsed.get("detail") or "")
                except Exception:  # noqa: BLE001
                    detail = content.decode("utf-8", "replace")[:200]
                if attempt == 0 and ("timestamp" in detail.lower() or "skew" in detail.lower()):
                    if self._sync_server_time():
                        self._add_telemetry("info", "lifecycle", "local clock corrected from server",
                                            {"offset_seconds": round(self._server_time_offset, 1)})
                        continue
                return status, hdrs, content
            try:
                data = json.loads(content.decode("utf-8") or "{}")
                if isinstance(data, dict) and data.get("server_time"):
                    self._set_time_offset(float(data["server_time"]) - time.time())
            except Exception:  # noqa: BLE001
                pass
            return status, hdrs, content
        return 401, {}, b'{"detail":"timestamp_skew"}'

    def rotate_credentials(self) -> Dict[str, Any]:
        new_key = crypto.generate_private_key()
        new_pub = crypto.private_public_b64(new_key)
        status, _h, content = self._signed_request(
            "POST", "/api/avds/agent/credentials/rotate", {"public_key": new_pub})
        if status != 200:
            raise AgentError(f"credential rotation failed ({status})")
        ident = self._identity()
        ident["private_key_pem"] = crypto.private_key_to_pem(new_key).decode("ascii")
        ident["public_key"] = new_pub
        self.store.write_json(IDENTITY_FILE, ident)
        return json.loads(content.decode("utf-8") or "{}")

    # ---------------------------------------------------------------- offline
    def _mark_offline(self, reason: str) -> Dict[str, Any]:
        if not self.offline:
            self.offline = True
            self.disconnected_at = time.time()
            self._add_telemetry("warning", "lifecycle", "control plane unreachable; using last verified policy",
                                {"reason": reason})
        return {"ok": False, "offline": True, "error": reason}

    def _mark_online(self) -> Tuple[bool, float]:
        if not self.offline:
            return False, 0.0
        self.offline = False
        seconds = max(0.0, time.time() - (self.disconnected_at or time.time()))
        self.disconnected_at = None
        self._add_telemetry("info", "lifecycle", "reconnected to control plane",
                            {"disconnected_seconds": round(seconds, 1)})
        return True, seconds

    # --------------------------------------------------------------- policy
    def _stored_policy(self, name: str = POLICY_FILE) -> Optional[Dict[str, Any]]:
        return self.store.read_json(name)

    def verify_policy_bundle(self, bundle: Dict[str, Any], signature: str,
                             public_key: Optional[str] = None, now: Optional[float] = None,
                             check_expiry: bool = True, check_agent: bool = True,
                             check_version: bool = True) -> Tuple[bool, Optional[str]]:
        if not isinstance(bundle, dict) or not signature:
            return False, "invalid_policy_bundle"
        key = public_key or self.pinned_public_key
        if not key:
            return False, "missing_signing_public_key"
        if not crypto.verify_payload(key, bundle, signature):
            return False, "invalid_policy_signature"
        if bundle.get("schema") != "avds.policy.v1":
            return False, "unsupported_policy_schema"
        if check_agent and str(bundle.get("agent_id")) != self.agent_id:
            return False, "policy_agent_mismatch"
        try:
            expires = float(bundle.get("expires_at"))
            issued = float(bundle.get("issued_at"))
        except (TypeError, ValueError):
            return False, "invalid_policy_timestamps"
        now = time.time() if now is None else now
        if check_expiry and expires < now:
            return False, "policy_expired"
        if issued > now + 300:
            return False, "policy_issued_in_future"
        version = bundle.get("version")
        if not isinstance(version, int) or version < 1:
            return False, "invalid_policy_version"
        if check_version:
            current = self._stored_policy()
            if current and isinstance(current.get("bundle"), dict):
                try:
                    if version < int(current["bundle"].get("version", 0)):
                        return False, "policy_downgrade_rejected"
                except (TypeError, ValueError):
                    pass
        cfg = bundle.get("config")
        if not isinstance(cfg, dict):
            return False, "invalid_policy_config"
        try:
            validate_config(cfg)
        except ValueError:
            return False, "invalid_policy_config"
        mods = bundle.get("modules")
        if not isinstance(mods, dict):
            return False, "invalid_policy_modules"
        for mid, entry in mods.items():
            if mid not in MODULE_REGISTRY:
                return False, f"unknown_module:{mid}"
            if not isinstance(entry, dict) or "enabled" not in entry:
                return False, f"invalid_module_entry:{mid}"
        return True, None

    def sync_policy(self) -> Dict[str, Any]:
        try:
            status, _h, content = self._signed_request("GET", "/api/avds/agent/policy")
        except TransportError as exc:
            self._mark_offline(str(exc))
            return {"ok": False, "offline": True, "error": "offline"}
        except OSError as exc:
            self._mark_offline(str(exc))
            return {"ok": False, "offline": True, "error": "offline"}
        if status != 200:
            return {"ok": False, "error": f"http-{status}",
                    "policy_version": self.config_version}
        data = json.loads(content.decode("utf-8") or "{}")
        bundle = data.get("bundle") if isinstance(data, dict) else None
        signature = data.get("signature") if isinstance(data, dict) else None
        ok, err = self.verify_policy_bundle(bundle or {}, signature or "")
        if not ok:
            self._add_telemetry("error", "policy", f"rejected policy bundle: {err}",
                                {"policy_version": (bundle or {}).get("version") if isinstance(bundle, dict) else None})
            return {"ok": False, "error": err, "policy_version": self.config_version}
        current = self._stored_policy()
        if current:
            self.store.write_json(POLICY_PREV_FILE, current)
        self.store.write_json(POLICY_FILE, {"bundle": bundle, "signature": signature})
        self._add_telemetry("info", "policy", "policy bundle verified and stored",
                            {"policy_version": bundle.get("version")})
        return {"ok": True, "policy_version": bundle.get("version"),
                "bundle_id": bundle.get("bundle_id"), "config": bundle.get("config", {}),
                "config_version": bundle.get("config_version")}

    def _require_valid_policy(self) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
        stored = self._stored_policy()
        if not stored:
            return None, None, "no_verified_policy"
        bundle = stored.get("bundle") or {}
        sig = stored.get("signature") or ""
        ok, err = self.verify_policy_bundle(bundle, sig, check_version=False)
        return (bundle, sig, None) if ok else (None, None, err)

    def local_validate_policy(self) -> Dict[str, Any]:
        stored = self._stored_policy()
        if not stored:
            return {"valid": False, "expired": False, "error": "no_verified_policy"}
        bundle = stored.get("bundle") or {}
        res = self.verify_policy_bundle(bundle, stored.get("signature") or "", check_version=False)
        expired = res[1] == "policy_expired"
        return {"valid": bool(res[0]), "expired": expired, "error": res[1],
                "policy_version": bundle.get("version"), "config_version": bundle.get("config_version")}

    def apply_policy(self) -> Dict[str, Any]:
        bundle, sig, err = self._require_valid_policy()
        if err:
            return {"ok": False, "error": err}
        applied = self.store.read_json(APPLIED_FILE, {}) or {}
        try:
            if int(bundle["version"]) < int(applied.get("policy_version", 0)):
                return {"ok": False, "error": "downgrade_rejected"}
        except (TypeError, ValueError):
            pass
        mods = bundle.get("modules", {})
        cfg = effective_config(bundle.get("config", {}))
        actions = list(cfg.get("enforcement_actions", []))
        if actions and not bool(mods.get("enforce.host", {}).get("enabled")):
            return {"ok": False, "error": "enforcement_module_disabled"}
        try:
            enforcement = self.helper.apply(actions) if actions else self.helper.verify([])
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        previous_helper_state = applied.get("helper_state", {})
        self.store.write_json(APPLIED_FILE, {
            "policy_version": bundle["version"],
            "bundle_id": bundle.get("bundle_id"),
            "config_version": bundle.get("config_version"),
            "applied_at": time.time(),
            "actions": actions,
            "helper_state": enforcement.get("state", {}),
            "previous_helper_state": previous_helper_state,
        })
        self._add_telemetry("info", "policy", "policy applied",
                            {"policy_version": bundle["version"], "actions": actions})
        return {"ok": True, "policy_version": bundle["version"],
                "bundle_id": bundle.get("bundle_id"), "actions": actions,
                "applied": enforcement.get("applied", {}), "simulated": True}

    def verify_policy(self) -> Dict[str, Any]:
        bundle, _sig, err = self._require_valid_policy()
        if err:
            return {"verified": False, "error": err}
        applied = self.store.read_json(APPLIED_FILE, {}) or {}
        cfg = effective_config(bundle.get("config", {}))
        actions = list(cfg.get("enforcement_actions", []))
        helper_check = self.helper.verify(actions)
        verified = (int(applied.get("policy_version", -1)) == int(bundle["version"])
                    and bool(helper_check.get("verified")))
        return {"verified": verified, "policy_version": bundle["version"],
                "applied_policy_version": applied.get("policy_version"),
                "actions": actions, "helper_state": helper_check.get("state", {}),
                "error": None if verified else "policy_not_applied_or_drifted"}

    def rollback_policy(self) -> Dict[str, Any]:
        prev = self._stored_policy(POLICY_PREV_FILE)
        if not prev:
            return {"ok": False, "error": "no_previous_policy"}
        bundle = prev.get("bundle") or {}
        ok, err = self.verify_policy_bundle(bundle, prev.get("signature") or "", check_version=False)
        if not ok:
            return {"ok": False, "error": err}
        current = self._stored_policy()
        if current:
            self.store.write_json(POLICY_PREV_FILE, current)
        self.store.write_json(POLICY_FILE, prev)
        applied = self.store.read_json(APPLIED_FILE, {}) or {}
        prev_helper = applied.get("previous_helper_state", {}) or {}
        try:
            self.helper.rollback(prev_helper)
        except Exception:  # noqa: BLE001
            pass
        cfg = effective_config(bundle.get("config", {}))
        actions = list(cfg.get("enforcement_actions", []))
        self.store.write_json(APPLIED_FILE, {
            "policy_version": bundle["version"], "bundle_id": bundle.get("bundle_id"),
            "config_version": bundle.get("config_version"), "applied_at": time.time(),
            "actions": actions, "helper_state": self.helper.current_state(),
            "previous_helper_state": applied.get("helper_state", {}),
        })
        self._add_telemetry("warning", "policy", "policy rolled back",
                            {"policy_version": bundle.get("version")})
        return {"ok": True, "rolled_back": True, "policy_version": bundle.get("version")}

    # ---------------------------------------------------------- policy accessors
    @property
    def policy_bundle(self) -> Optional[Dict[str, Any]]:
        stored = self._stored_policy()
        return (stored or {}).get("bundle") if stored else None

    @property
    def config(self) -> Dict[str, Any]:
        bundle = self.policy_bundle
        return effective_config((bundle or {}).get("config", {}))

    @property
    def config_version(self) -> int:
        bundle = self.policy_bundle
        try:
            return int((bundle or {}).get("config_version", 0))
        except (TypeError, ValueError):
            return 0

    @property
    def applied_policy_version(self) -> int:
        applied = self.store.read_json(APPLIED_FILE, {}) or {}
        try:
            return int(applied.get("policy_version", 0))
        except (TypeError, ValueError):
            return 0

    def enabled_modules(self) -> Dict[str, bool]:
        bundle = self.policy_bundle
        if bundle:
            mods = bundle.get("modules", {})
            return {mid: bool((mods.get(mid) or {}).get("enabled"))
                    for mid in MODULE_REGISTRY if module_supports(
                        MODULE_REGISTRY[mid], self.platform.os_name, self.platform.arch, self.current_version)}
        return {k: v for k, v in default_modules_for(
            self.platform.os_name, self.platform.arch, self.current_version).items() if v}

    def supported_modules(self) -> Dict[str, Any]:
        return {
            mid: {"supported": module_supports(mod, self.platform.os_name, self.platform.arch, self.current_version),
                  "enabled": bool(self.enabled_modules().get(mid))}
            for mid, mod in MODULE_REGISTRY.items()
        }

    # ------------------------------------------------------------ heartbeat
    def _heartbeat_payload(self) -> Dict[str, Any]:
        reconnected, seconds = self._mark_online() if self.offline else (False, 0.0)
        inv = self.platform.collect_inventory()
        bundle = self.policy_bundle
        return {
            "agent_version": self.current_version,
            "os": normalize_os(self.platform.os_name),
            "arch": self.platform.arch,
            "hostname": self.platform.hostname,
            "status": "uninstalled" if self.uninstalled else "online",
            "modules": self.supported_modules(),
            "inventory": inv,
            "policy_version": int((bundle or {}).get("version", 0) or 0),
            "applied_policy_version": self.applied_policy_version,
            "config_version": self.config_version,
            "reconnected": reconnected,
            "disconnected_seconds": round(seconds, 1),
            "applied_policy": bool(self.applied_policy_version),
        }

    def heartbeat(self) -> Dict[str, Any]:
        if not self.enrolled or self.uninstalled:
            return {"ok": False, "error": "not_enrolled"}
        payload = self._heartbeat_payload()
        try:
            status, _h, content = self._signed_request("POST", "/api/avds/agent/heartbeat", payload)
        except TransportError as exc:
            return self._mark_offline(str(exc))
        except OSError as exc:
            return self._mark_offline(str(exc))
        if status != 200:
            if status in (401, 403):
                return {"ok": False, "revoked_or_unauthorized": True, "status": status}
            return {"ok": False, "error": f"http-{status}"}
        data = json.loads(content.decode("utf-8") or "{}")
        self.last_heartbeat = data
        return {"ok": True, **data, "reconnected": payload["reconnected"],
                "disconnected_seconds": payload["disconnected_seconds"]}

    # ----------------------------------------------------------- telemetry
    def send_telemetry(self, events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        if not self.enrolled or self.uninstalled:
            return {"ok": False, "error": "not_enrolled"}
        events = events if events is not None else self.drain_telemetry()
        if not events:
            return {"ok": True, "sent": 0}
        inv = self.platform.collect_inventory()
        try:
            status, _h, content = self._signed_request(
                "POST", "/api/avds/agent/telemetry", {"events": events[:100], "inventory": inv})
        except OSError as exc:
            self.telemetry_buffer.extend(events)
            return self._mark_offline(str(exc))
        if status != 200:
            self.telemetry_buffer.extend(events)
            return {"ok": False, "error": f"http-{status}"}
        return {"ok": True, "sent": len(events)}

    # ---------------------------------------------------------------- jobs
    def _result_key(self, job_type: str, params: Dict[str, Any]) -> str:
        if params.get("idempotency_key"):
            return str(params["idempotency_key"])
        return ""

    def _cached_result(self, job: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        jid = job.get("job_id")
        if jid and jid in self.processed_jobs:
            return self.processed_jobs[jid]
        idem = job.get("idempotency_key")
        if idem:
            for cached in self.processed_jobs.values():
                if cached.get("idempotency_key") == idem:
                    return cached
        return None

    def poll_jobs(self) -> Dict[str, Any]:
        try:
            status, _h, content = self._signed_request(
                "POST", "/api/avds/agent/jobs/poll",
                {"max_jobs": 5, "supported_jobs": list(JOB_TYPES)})
        except OSError as exc:
            return self._mark_offline(str(exc))
        if status != 200:
            return {"ok": False, "error": f"http-{status}", "jobs": []}
        data = json.loads(content.decode("utf-8") or "{}")
        return {"ok": True, "jobs": data.get("jobs", []) or []}

    def report_result(self, job: Dict[str, Any], status: str, result: Dict[str, Any],
                      error: Optional[str] = None) -> Dict[str, Any]:
        job_id = job.get("job_id") or job.get("id")
        payload = {
            "job_id": job_id,
            "status": status,
            "result": result,
            "error": error,
            "idempotency_key": job.get("idempotency_key") or "",
        }
        path = f"/api/avds/agent/jobs/{job_id}/result"
        try:
            st, _h, content = self._signed_request("POST", path, payload)
        except OSError:
            self.pending_results.append({"path": path, "payload": payload})
            del self.pending_results[:-200]
            self.store.write_json(PENDING_RESULTS_FILE, self.pending_results)
            return {"ok": False, "error": "offline_buffered"}
        if st != 200:
            return {"ok": False, "error": f"http-{st}", "detail": content.decode("utf-8", "replace")[:300]}
        return {"ok": True, **json.loads(content.decode("utf-8") or "{}")}

    def flush_pending_results(self) -> None:
        if not self.pending_results:
            return
        remaining = []
        for item in self.pending_results:
            try:
                st, _h, _c = self._signed_request("POST", item["path"], item["payload"])
                if st not in (200, 404, 409):
                    remaining.append(item)
            except OSError:
                remaining.append(item)
        self.pending_results = remaining
        self.store.write_json(PENDING_RESULTS_FILE, self.pending_results)

    def _health_check(self, version: str) -> bool:
        if version in self.fail_activation_versions:
            return False
        hook = self._hooks.get("health_check")
        if callable(hook):
            return bool(hook(version))
        return True

    def _fetch_release(self, release_id: str) -> Tuple[Dict[str, Any], str, bytes]:
        status, _h, content = self._signed_request(
            "GET", f"/api/avds/agent/releases/{release_id}/manifest")
        if status != 200:
            raise AgentError(f"release manifest unavailable ({status})")
        data = json.loads(content.decode("utf-8") or "{}")
        manifest = data.get("manifest") or {}
        signature = data.get("signature") or ""
        status, _h, artifact = self._signed_request(
            "GET", f"/api/avds/agent/releases/{release_id}/artifact")
        if status != 200:
            raise AgentError(f"release artifact unavailable ({status})")
        return manifest, signature, artifact

    def execute_job(self, job: Dict[str, Any]) -> Dict[str, Any]:
        """Execute one job locally (no reporting). Duplicate-safe."""
        cached = self._cached_result(job)
        if cached is not None:
            return {"status": cached["status"], "result": cached.get("result", {}),
                    "error": cached.get("error"), "duplicate": True}

        job_type = str(job.get("job_type") or "")
        job_id = job.get("job_id") or job.get("id") or ""
        params = job.get("params") or {}

        def finish(status: str, result: Dict[str, Any], error: Optional[str] = None) -> Dict[str, Any]:
            entry = {
                "job_id": job_id, "job_type": job_type, "status": status,
                "result": result, "error": error,
                "idempotency_key": job.get("idempotency_key") or "",
                "completed_at": time.time(),
            }
            self.processed_jobs[job_id] = entry
            self.store.write_json(PROCESSED_FILE, self.processed_jobs)
            return {"status": status, "result": result, "error": error}

        try:
            params = validate_job_params(job_type, params)
        except ValueError as exc:
            self._add_telemetry("error", "job", f"rejected job {job_type}: {exc}", {"job_id": job_id})
            return finish("failed", {}, str(exc))

        if job_type in SENSITIVE_JOB_TYPES and not bool(job.get("approved")):
            self._add_telemetry("error", "job", f"unapproved sensitive job refused: {job_type}",
                                {"job_id": job_id})
            return finish("failed", {}, "approval_required")

        mid = job_module(job_type)
        if mid not in MODULE_REGISTRY:
            return finish("failed", {}, "unknown_capability")
        if not module_supports(MODULE_REGISTRY[mid], self.platform.os_name,
                               self.platform.arch, self.current_version):
            return finish("failed", {}, "incompatible_capability")
        if not self.enabled_modules().get(mid):
            self._add_telemetry("warning", "job", f"job refused: module {mid} disabled",
                                {"job_id": job_id, "job_type": job_type})
            return finish("failed", {}, f"module_disabled:{mid}")

        try:
            if job_type == "INVENTORY_REFRESH":
                inv = self.platform.collect_inventory()
                sw = self.platform.collect_software()
                return finish("succeeded", {"inventory": inv, "software": sw[:200],
                                            "software_count": len(sw)})
            if job_type == "EVIDENCE_COLLECTION":
                ev = self.platform.collect_evidence(quick=bool(params.get("quick", False)),
                                                    exposure=params.get("exposure"))
                return finish("succeeded", {
                    "source": "avds-agent",
                    "collected_at": ev.get("collector", {}).get("collected_at"),
                    "quick": bool(params.get("quick", False)),
                    "evidence": ev,
                    "assist": "civicshield-evidence",
                })
            if job_type == "VULNERABILITY_ASSESSMENT":
                sw = self.platform.collect_software()
                candidates = []
                for item in sw:
                    name = str(item.get("name", "")).lower()
                    ver = str(item.get("version", ""))
                    if name in ("openssl", "openssh-server", "nginx", "python-requests"):
                        candidates.append({**item, "reason": "inventory-baseline-review"})
                return finish("succeeded", {
                    "assessed": len(sw), "scope": params.get("scope", "packages"),
                    "candidates": candidates, "note": "read-only version telemetry; not proof of exploitability",
                })
            if job_type == "POLICY_SYNC":
                res = self.sync_policy()
                if not res.get("ok"):
                    return finish("failed", res, str(res.get("error") or "policy_sync_failed"))
                return finish("succeeded", res)
            if job_type == "POLICY_VALIDATE":
                res = self.local_validate_policy()
                return finish("succeeded", res)
            if job_type == "POLICY_APPLY":
                res = self.apply_policy()
                if not res.get("ok"):
                    return finish("failed", res, str(res.get("error")))
                return finish("succeeded", res)
            if job_type == "POLICY_VERIFY":
                res = self.verify_policy()
                return finish("succeeded", res)
            if job_type == "HEALTH_CHECK":
                return finish("succeeded", {
                    "healthy": True, "version": self.current_version,
                    "uptime_seconds": self.platform.uptime_seconds(),
                    "enabled_modules": [k for k, v in self.enabled_modules().items() if v],
                    "applied_policy_version": self.applied_policy_version,
                })
            if job_type == "CONFIGURATION_UPDATE":
                res = self.sync_policy()
                if not res.get("ok"):
                    return finish("failed", res, str(res.get("error") or "config_sync_failed"))
                return finish("succeeded", {"config_version": self.config_version,
                                            "config": self.config,
                                            "policy_version": res.get("policy_version")})
            if job_type == "POLICY_ROLLBACK":
                res = self.rollback_policy()
                if not res.get("ok"):
                    return finish("failed", res, str(res.get("error")))
                return finish("succeeded", res)
            if job_type == "AGENT_RESTART":
                delay = int(params.get("delay_seconds") or 0)
                if delay:
                    time.sleep(delay)
                res = self.platform.restart_service()
                return finish("succeeded", {**res, "version": self.current_version})
            if job_type == "AGENT_UPGRADE":
                rid = params["release_id"]
                try:
                    manifest, signature, artifact = self._fetch_release(rid)
                except AgentError as exc:
                    return finish("failed", {}, str(exc))
                try:
                    res = self.updater.stage_and_activate(
                        manifest, signature, artifact, self.pinned_public_key,
                        self.platform.os_name, self.platform.arch,
                        health_check=self._health_check, expected_release_id=rid,
                    )
                except Exception as exc:  # noqa: BLE001
                    return finish("failed", {"to_version": manifest.get("version")},
                                  f"upgrade_error:{type(exc).__name__}")
                res = dict(res)
                if res.get("activated"):
                    self._add_telemetry("info", "update", "agent upgraded",
                                        {"from": manifest.get("version"), "to": res.get("to_version")})
                    return finish("succeeded", res)
                err = res.get("error") or res.get("status") or "upgrade_failed"
                self._add_telemetry("error", "update", f"agent upgrade failed: {err}",
                                    {"to": res.get("to_version"), "rolled_back": bool(res.get("rolled_back"))})
                return finish("failed", res, str(err))
            if job_type == "AGENT_ROLLBACK":
                res = self.updater.rollback(params.get("target_version"), health_check=self._health_check)
                res = dict(res)
                if res.get("status") == "rolled_back" and res.get("rolled_back"):
                    self._add_telemetry("warning", "update", "agent rolled back",
                                        {"to": res.get("current_version")})
                    return finish("succeeded", res)
                return finish("failed", res, str(res.get("error") or "rollback_failed"))
            if job_type == "AGENT_UNINSTALL":
                res = self.platform.uninstall_service()
                return finish("succeeded", {**res, "controlled": True})
            if job_type == "SHELL_COMMAND":
                res = self.platform.run_shell_command(
                    params["command"],
                    timeout_seconds=int(params.get("timeout_seconds") or 30),
                )
                self._add_telemetry("info", "terminal", "terminal command executed",
                                    {"job_id": job_id, "exit_code": res.get("exit_code"),
                                     "duration_ms": res.get("duration_ms")})
                return finish("succeeded", res)
            if job_type == "COLLECT_SECURITY_EVENTS":
                state = self.store.read_json("aidr_event_state.json", {}) or {}
                events, new_state = self.platform.collect_security_events(
                    limit=int(params.get("limit") or 100), state=state)
                if new_state:
                    self.store.write_json("aidr_event_state.json", new_state)
                self._add_telemetry("info", "aidr", f"collected {len(events)} security events",
                                    {"job_id": job_id, "count": len(events)})
                return finish("succeeded", {"events": events, "count": len(events),
                                            "collected_at": time.time()})
            if job_type == "YARA_SCAN":
                res = self.platform.run_yara_scan(
                    rules=params.get("rules") or [], paths=params.get("paths"),
                    max_files=int(params.get("max_files") or 1000),
                    max_bytes=int(params.get("max_bytes") or 2_000_000))
                self._add_telemetry("info", "aidr", f"yara scan: {res.get('scanned', 0)} files, "
                                    f"{len(res.get('matches') or [])} matches",
                                    {"job_id": job_id, "scanned": res.get("scanned"),
                                     "matches": len(res.get("matches") or [])})
                return finish("succeeded", res)
            if job_type == "FIREWALL_LIST":
                res = self.platform.list_firewall_rules()
                return finish("succeeded", res)
            if job_type == "RESPONSE_ACTION":
                res = self.platform.apply_response_action(
                    params["action"], params["target"], params)
                if not isinstance(res, dict):
                    res = {"ok": False, "error": "invalid_response"}
                if res.get("ok"):
                    self._add_telemetry("warning", "aidr", f"response action {params['action']} executed",
                                        {"job_id": job_id, "target": params["target"]})
                    return finish("succeeded", res)
                return finish("failed", res, str(res.get("error") or "response_action_failed"))
            return finish("failed", {}, "unsupported_job")
        except Exception as exc:  # noqa: BLE001 - never crash the agent loop on a job
            self._add_telemetry("error", "job", f"job {job_type} raised {type(exc).__name__}",
                                {"job_id": job_id})
            return finish("failed", {}, f"job_error:{type(exc).__name__}")

    def _post_uninstall_cleanup(self) -> None:
        self.uninstalled = True
        for name in (IDENTITY_FILE, POLICY_FILE, POLICY_PREV_FILE, APPLIED_FILE, PROCESSED_FILE):
            self.store.remove(name)
        self._add_telemetry("warning", "lifecycle", "agent uninstalled locally", {})

    def run_jobs(self, jobs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for job in jobs:
            result = self.execute_job(job)
            rep = self.report_result(job, result["status"], result["result"], result.get("error"))
            out.append({"job_id": job.get("job_id"), "job_type": job.get("job_type"),
                        **result, "reported": rep})
            if job.get("job_type") == "AGENT_UNINSTALL" and result.get("status") == "succeeded":
                self._post_uninstall_cleanup()
                out[-1]["reported"] = rep
                break
        return out

    # --------------------------------------------------------------- loop
    def run_once(self) -> Dict[str, Any]:
        """One outbound polling cycle: heartbeat, policy sync, jobs, telemetry."""
        if not self.enrolled and not self.uninstalled:
            return {"ok": False, "error": "not_enrolled"}
        if self.uninstalled:
            return {"ok": False, "error": "uninstalled"}
        hb = self.heartbeat()
        if not hb.get("ok"):
            return {"ok": False, "heartbeat": hb, "offline": bool(hb.get("offline"))}
        # flush results buffered while offline (server is idempotent)
        self.flush_pending_results()
        # policy sync when server advertises a newer version or none stored locally
        server_pv = int(hb.get("policy_version") or 0)
        local_pv = int((self.policy_bundle or {}).get("version") or 0)
        policy_sync = None
        if self.policy_bundle is None or server_pv > local_pv:
            policy_sync = self.sync_policy()
        poll = self.poll_jobs()
        jobs_out = []
        if poll.get("ok"):
            jobs_out = self.run_jobs(poll.get("jobs", []))
        telemetry = None
        if self.config.get("telemetry_upload", True):
            telemetry = self.send_telemetry()
        return {
            "ok": True, "reconnected": bool(hb.get("reconnected")),
            "policy_sync": policy_sync, "jobs": jobs_out, "telemetry": telemetry,
            "status": "uninstalled" if self.uninstalled else "online",
        }

    def run_forever(self, interval: Optional[float] = None, max_cycles: int = 0,
                    stop_when: Optional[Callable[[], bool]] = None) -> None:
        cycles = 0
        while not self.uninstalled:
            if stop_when and stop_when():
                break
            info = self.config
            if self.offline:
                wait = max(5, int(info.get("heartbeat_interval_seconds", 30)))
            else:
                wait = max(3, int(info.get("poll_interval_seconds", 10)))
            try:
                self.run_once()
            except Exception:  # noqa: BLE001 - keep the daemon alive
                pass
            cycles += 1
            if max_cycles and cycles >= max_cycles:
                break
            time.sleep(interval if interval is not None else wait)
