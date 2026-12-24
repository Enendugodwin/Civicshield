"""AVDS control-plane service.

Owns identity/enrollment, per-agent Ed25519 request authentication,
request replay protection, signed policy bundles, typed jobs with approval
and idempotency, signed releases and staged rollouts, telemetry and auditing.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

_HERE = Path(__file__).resolve()
_ROOT = _HERE.parents[3]
if str(_ROOT) not in sys.path:
    sys.path.append(str(_ROOT))

from avds_agent import crypto as av_crypto  # noqa: E402
from avds_agent import spec as av_spec  # noqa: E402

from app import governance  # noqa: E402
from app.models.models import Asset, AuditEvent  # noqa: E402
from app.avds.models import (  # noqa: E402
    AVDSAgent, AVDSAssetLink, AVDSEnrollmentToken, AVDSJob, AVDSPolicyBundle, AVDSRelease,
    AVDSRequestNonce, AVDSRollout, AVDSTelemetry, AVDSUpdateHistory,
)

# ---------------------------------------------------------------------------
# Settings / signing key
# ---------------------------------------------------------------------------


def min_supported_version() -> str:
    return os.getenv("AVDS_MIN_SUPPORTED_VERSION", av_spec.MIN_SUPPORTED_VERSION_DEFAULT)


def offline_after_seconds() -> int:
    try:
        return max(10, int(os.getenv("AVDS_OFFLINE_AFTER_SECONDS", "90")))
    except ValueError:
        return 90


def policy_ttl_seconds() -> int:
    try:
        return max(1, int(os.getenv("AVDS_POLICY_TTL_SECONDS", "86400")))
    except ValueError:
        return 86400


def job_lease_seconds() -> int:
    try:
        return max(10, int(os.getenv("AVDS_JOB_LEASE_SECONDS", "60")))
    except ValueError:
        return 60


def request_skew_seconds() -> int:
    try:
        return max(30, int(os.getenv("AVDS_REQUEST_SKEW_SECONDS", "300")))
    except ValueError:
        return 300


def signing_key_path() -> Path:
    explicit = os.getenv("AVDS_SIGNING_KEY_PATH")
    if explicit:
        return Path(explicit)
    data_dir = os.getenv("CIVICSHIELD_DATA_DIR")
    if data_dir:
        return Path(data_dir) / "avds_signing_key.pem"
    if os.getenv("VERCEL"):
        return Path("/tmp/avds_signing_key.pem")
    return _HERE.parents[2] / "data" / "avds_signing_key.pem"


_KEY_CACHE: Dict[str, Any] = {}


def load_signing_key():
    """Load the control-plane Ed25519 signing key from a file outside the DB.

    The private key is never stored in the database or sent to agents.
    Generate-on-first-use keeps local/demo setups zero-config; production
    should mount an externally managed key via AVDS_SIGNING_KEY_PATH.
    """
    path = signing_key_path()
    key = str(path)
    if key in _KEY_CACHE:
        return _KEY_CACHE[key]
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        raw = path.read_bytes()
        priv = av_crypto.load_private_key_pem(raw)
    else:
        priv = av_crypto.generate_private_key()
        pem = av_crypto.private_key_to_pem(priv)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(pem)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    _KEY_CACHE[key] = priv
    return priv


def signing_public_key_b64() -> str:
    return av_crypto.private_public_b64(load_signing_key())


def reset_signing_key_cache() -> None:
    _KEY_CACHE.clear()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _audit(db: Session, actor: str, action: str, detail: str = "") -> None:
    db.add(AuditEvent(actor=actor, action=action, detail=str(detail)[:2000]))
    db.commit()


def _loads(text: Optional[str], default: Any = None) -> Any:
    try:
        return json.loads(text) if text else default
    except (ValueError, TypeError):
        return default


def _dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True)


def _session_actor(agent_id: str) -> str:
    return f"agent:{agent_id}"


def add_telemetry(db: Session, agent_id: str, kind: str, level: str,
                  message: str, data: Any = None, commit: bool = True) -> None:
    db.add(AVDSTelemetry(agent_id=agent_id, kind=kind[:32], level=level[:16],
                         message=str(message)[:1000], data_json=_dumps(data or {})))
    # Bound growth (keep the newest 5000 rows globally).
    try:
        total = db.query(AVDSTelemetry).count()
        if total > 5200:
            cutoff = db.query(AVDSTelemetry.id).order_by(AVDSTelemetry.id.desc()).offset(5000).first()
            if cutoff:
                db.query(AVDSTelemetry).filter(AVDSTelemetry.id <= cutoff[0]).delete(synchronize_session=False)
    except Exception:
        pass
    if commit:
        db.commit()


def effective_status(agent: AVDSAgent, now: Optional[float] = None) -> str:
    if agent.status == "uninstalled":
        return "uninstalled"
    if agent.revoked:
        return "revoked"
    now = time.time() if now is None else now
    last = float(agent.last_heartbeat or 0.0)
    if last > 0 and now - last <= offline_after_seconds():
        return "online"
    return "offline"


def agent_os(agent: AVDSAgent) -> str:
    return av_spec.normalize_os(agent.os or "")


def agent_arch(agent: AVDSAgent) -> str:
    return av_spec.normalize_arch(agent.arch or "")


def agent_enabled_modules(agent: AVDSAgent) -> Dict[str, bool]:
    raw = _loads(agent.enabled_modules_json, {}) or {}
    out = {}
    for mid, mod in av_spec.MODULE_REGISTRY.items():
        supported = av_spec.module_supports(mod, agent_os(agent),
                                            agent_arch(agent), agent.agent_version or "0.0.0")
        # Newly introduced default-enabled modules are available without an
        # explicit migration of the stored map; approval-gated modules stay off.
        default = bool(mod.get("default_enabled", False))
        out[mid] = bool(raw.get(mid, default)) and supported
    return out


def agent_config(agent: AVDSAgent) -> Dict[str, Any]:
    return av_spec.effective_config(_loads(agent.config_json, {}) or {})


def serialize_agent(agent: AVDSAgent, now: Optional[float] = None) -> Dict[str, Any]:
    now = time.time() if now is None else now
    status = effective_status(agent, now)
    caps = _loads(agent.capabilities_json, {}) or {}
    enabled = agent_enabled_modules(agent)
    return {
        "id": agent.id,
        "name": agent.name or agent.hostname,
        "hostname": agent.hostname,
        "os": agent_os(agent),
        "arch": agent.arch,
        "agent_version": agent.agent_version,
        "group_name": agent.group_name,
        "status": status,
        "online": status == "online",
        "revoked": bool(agent.revoked),
        "revoked_at": agent.revoked_at,
        "last_heartbeat": agent.last_heartbeat,
        "last_heartbeat_age_seconds": round(now - agent.last_heartbeat, 1) if agent.last_heartbeat else None,
        "enrolled_at": agent.enrolled_at,
        "capabilities": caps,
        "enabled_modules": enabled,
        "config": agent_config(agent),
        "desired_config_version": agent.desired_config_version,
        "desired_policy_version": agent.desired_policy_version,
        "reported_policy_version": agent.reported_policy_version,
        "applied_policy_version": agent.applied_policy_version,
        "reported_config_version": agent.reported_config_version,
        "inventory": _loads(agent.inventory_json, {}) or {},
        "update_status": agent.update_status or "",
        "last_update_error": agent.last_update_error or "",
        "uninstall_requested": bool(agent.uninstall_requested),
        "offline_after_seconds": offline_after_seconds(),
        "min_supported_agent_version": min_supported_version(),
    }


def serialize_job(job: AVDSJob) -> Dict[str, Any]:
    return {
        "id": job.id,
        "agent_id": job.agent_id,
        "job_type": job.job_type,
        "params": _loads(job.params_json, {}) or {},
        "status": job.status,
        "requires_approval": bool(job.requires_approval),
        "approved": bool(job.approved_by),
        "approved_by": job.approved_by or "",
        "requested_by": job.requested_by or "",
        "idempotency_key": job.idempotency_key or "",
        "rollout_id": job.rollout_id or "",
        "result": _loads(job.result_json, {}) or {},
        "error": job.error or "",
        "attempts": job.attempts,
        "max_attempts": job.max_attempts,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
        "dispatched_at": job.dispatched_at,
        "completed_at": job.completed_at,
    }


def serialize_release(row: AVDSRelease) -> Dict[str, Any]:
    return {
        "id": row.id,
        "version": row.version,
        "os": row.os,
        "arch": row.arch,
        "notes": row.notes,
        "sha256": row.sha256,
        "size": row.size,
        "manifest": _loads(row.manifest_json, {}) or {},
        "signature": row.signature,
        "compatible_from": row.compatible_from or "",
        "compatible_to": row.compatible_to or "",
        "created_by": row.created_by,
        "created_at": row.created_at,
    }


def serialize_update(row: AVDSUpdateHistory) -> Dict[str, Any]:
    return {
        "id": row.id, "job_id": row.job_id, "agent_id": row.agent_id,
        "release_id": row.release_id, "rollout_id": row.rollout_id,
        "from_version": row.from_version, "to_version": row.to_version,
        "status": row.status, "error": row.error or "",
        "detail": _loads(row.detail_json, {}) or {},
        "created_at": row.created_at, "updated_at": row.updated_at,
    }


def serialize_telemetry(row: AVDSTelemetry) -> Dict[str, Any]:
    return {"id": row.id, "agent_id": row.agent_id, "kind": row.kind,
            "level": row.level, "message": row.message,
            "data": _loads(row.data_json, {}) or {}, "created_at": row.created_at}


def serialize_rollout(db: Session, rollout: AVDSRollout) -> Dict[str, Any]:
    jobs = db.query(AVDSJob).filter(AVDSJob.rollout_id == rollout.id).all()
    counts = {k: 0 for k in ("queued", "pending_approval", "dispatched", "succeeded", "failed", "cancelled", "rejected")}
    for j in jobs:
        counts[j.status] = counts.get(j.status, 0) + 1
    total = len(jobs)
    done = counts["succeeded"] + counts["failed"] + counts["cancelled"] + counts["rejected"]
    return {
        "id": rollout.id, "name": rollout.name, "release_id": rollout.release_id,
        "mode": rollout.mode, "status": rollout.status,
        "targets": _loads(rollout.targets_json, []) or [],
        "selector": _loads(rollout.selector_json, {}) or {},
        "created_by": rollout.created_by, "created_at": rollout.created_at,
        "updated_at": rollout.updated_at,
        "progress": {**counts, "total": total, "done": done},
    }


# ---------------------------------------------------------------------------
# Enrollment / agent lifecycle
# ---------------------------------------------------------------------------


def create_enrollment_token(db: Session, actor: str, label: str = "",
                            ttl_seconds: int = 900, max_uses: int = 1,
                            group_name: str = "default", note: str = "") -> Dict[str, Any]:
    try:
        ttl = int(ttl_seconds)
    except (TypeError, ValueError):
        raise HTTPException(422, "ttl_seconds must be an integer")
    ttl = max(60, min(3600, ttl))  # short-lived only
    try:
        uses = max(1, min(100, int(max_uses)))
    except (TypeError, ValueError):
        raise HTTPException(422, "max_uses must be an integer")
    token = "avds_enroll_" + secrets.token_urlsafe(24)
    now = time.time()
    row = AVDSEnrollmentToken(
        token_hash=av_crypto.sha256_hex(token.encode()),
        label=str(label or "")[:120], group_name=str(group_name or "default")[:64],
        created_by=actor, created_at=now, expires_at=now + ttl,
        max_uses=uses, note=str(note or "")[:500],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, actor, "avds.enrollment_token.created",
           f"token_id={row.id} label={row.label} expires_at={row.expires_at} max_uses={uses}")
    return {"id": row.id, "token": token, "label": row.label, "group_name": row.group_name,
            "expires_at": row.expires_at, "ttl_seconds": ttl, "max_uses": uses,
            "note": row.note}


def enroll_agent(db: Session, body: Dict[str, Any], now: Optional[float] = None) -> Dict[str, Any]:
    now = time.time() if now is None else now
    token = str(body.get("token") or "")
    if not token:
        raise HTTPException(422, "enrollment token is required")
    row = db.query(AVDSEnrollmentToken).filter(
        AVDSEnrollmentToken.token_hash == av_crypto.sha256_hex(token.encode())).first()
    if row is None or row.revoked or row.expires_at < now or row.uses >= row.max_uses:
        _audit(db, "anonymous", "avds.enrollment.rejected",
               f"reason={'unknown_or_revoked_or_expired'} label={(body.get('name') or body.get('hostname') or '')[:60]}")
        raise HTTPException(401, "invalid or expired enrollment token")

    hostname = str(body.get("hostname") or "").strip()[:255]
    name = str(body.get("name") or hostname).strip()[:255]
    os_name = av_spec.normalize_os(str(body.get("os") or ""))
    arch = av_spec.normalize_arch(str(body.get("arch") or ""))
    version = str(body.get("agent_version") or "").strip()
    public_key = str(body.get("public_key") or "").strip()
    group_name = str(body.get("group_name") or row.group_name or "default").strip()[:64] or "default"
    if not hostname:
        raise HTTPException(422, "hostname is required")
    if os_name not in ("linux", "windows"):
        raise HTTPException(422, "os must be linux or windows")
    if arch not in ("x86_64", "arm64"):
        raise HTTPException(422, "unsupported arch")
    if not av_spec.valid_version(version):
        raise HTTPException(422, "agent_version must be semver")
    if av_spec.compare_versions(version, min_supported_version()) < 0:
        _audit(db, "anonymous", "avds.enrollment.rejected",
               f"reason=version_below_min agent_version={version} min={min_supported_version()}")
        raise HTTPException(426, f"agent version {version} is below minimum supported {min_supported_version()}")
    try:
        av_crypto.load_public_key_b64(public_key)
    except ValueError:
        raise HTTPException(422, "public_key must be a valid Ed25519 public key")

    reported = body.get("modules") if isinstance(body.get("modules"), dict) else {}
    caps = {}
    for mid, mod in av_spec.MODULE_REGISTRY.items():
        caps[mid] = {
            "supported": bool(reported.get(mid, av_spec.module_supports(mod, os_name, arch, version))),
            "version": mod.get("version"),
        }
    enabled = av_spec.default_modules_for(os_name, arch, version)
    agent_id = "agt_" + secrets.token_hex(6)
    while db.get(AVDSAgent, agent_id) is not None:
        agent_id = "agt_" + secrets.token_hex(6)
    config = dict(av_spec.DEFAULT_CONFIG)
    agent = AVDSAgent(
        id=agent_id, name=name, hostname=hostname, os=os_name, arch=arch,
        agent_version=version, group_name=group_name, public_key=public_key,
        status="online", revoked=0, last_heartbeat=now, last_contact_status="enrolled",
        capabilities_json=_dumps(caps), enabled_modules_json=_dumps(enabled),
        config_json=_dumps(config), desired_config_version=1, desired_policy_version=1,
        reported_policy_version=0, applied_policy_version=0, reported_config_version=0,
        inventory_json=_dumps(body.get("inventory") or {}),
        enrolled_at=now, updated_at=now,
    )
    db.add(agent)
    row.uses += 1
    db.commit()
    db.refresh(agent)
    policy = issue_policy_bundle(db, agent, actor=_session_actor(agent.id), version=1)
    try:
        ensure_agent_asset(db, agent, actor=_session_actor(agent.id))
    except Exception:
        pass
    add_telemetry(db, agent.id, "lifecycle", "info", "agent enrolled",
                  {"hostname": hostname, "agent_version": version, "policy_version": policy.version})
    _audit(db, _session_actor(agent.id), "avds.agent.enrolled",
           f"agent_id={agent.id} hostname={hostname} os={os_name} arch={arch} version={version}")
    return {
        "agent_id": agent.id,
        "name": agent.name,
        "signing_public_key": signing_public_key_b64(),
        "policy_version": policy.version,
        "server_time": now,
        "heartbeat_interval_seconds": agent_config(agent)["heartbeat_interval_seconds"],
        "poll_interval_seconds": agent_config(agent)["poll_interval_seconds"],
    }


def link_info(db: Session, agent_id: str) -> Dict[str, Any]:
    link = db.query(AVDSAssetLink).filter(AVDSAssetLink.agent_id == agent_id).first()
    if link is None:
        return {"linked": False, "asset_id": None, "asset_name": "", "asset_hostname": ""}
    asset = db.query(Asset).filter(Asset.id == link.asset_id, Asset.retired == 0).first()
    if asset is None:
        return {"linked": False, "asset_id": None, "asset_name": "", "asset_hostname": ""}
    return {"linked": True, "asset_id": asset.id, "asset_name": asset.name,
            "asset_hostname": asset.hostname or "", "linked_at": link.linked_at,
            "linked_by": link.linked_by}


def bind_agent_asset(db: Session, agent: AVDSAgent, asset_id: int, actor: str) -> Dict[str, Any]:
    asset = db.query(Asset).filter(Asset.id == int(asset_id), Asset.retired == 0).first()
    if asset is None:
        raise HTTPException(404, "asset not found")
    link = db.query(AVDSAssetLink).filter(AVDSAssetLink.agent_id == agent.id).first()
    now = time.time()
    if link is None:
        link = AVDSAssetLink(agent_id=agent.id, asset_id=asset.id, linked_by=actor, linked_at=now)
        db.add(link)
    else:
        link.asset_id = asset.id
        link.linked_by = actor
        link.linked_at = now
    db.commit()
    add_telemetry(db, agent.id, "assist", "info",
                  f"agent linked to CivicShield asset {asset.name} (#{asset.id})",
                  {"asset_id": asset.id, "by": actor})
    _audit(db, actor, "avds.asset.bound",
           f"agent_id={agent.id} asset_id={asset.id} asset_hostname={asset.hostname or ''}")
    return link_info(db, agent.id)


def ensure_agent_asset(db: Session, agent: AVDSAgent, actor: str = "system",
                       auto_match: bool = True, audit: bool = True) -> Optional[Asset]:
    """Return the linked CivicShield asset, auto-matching by hostname/name if unbound."""
    link = db.query(AVDSAssetLink).filter(AVDSAssetLink.agent_id == agent.id).first()
    if link is not None:
        asset = db.query(Asset).filter(Asset.id == link.asset_id, Asset.retired == 0).first()
        if asset is not None:
            return asset
    if not auto_match:
        return None
    hosts = {str(agent.hostname or "").strip().lower(), str(agent.name or "").strip().lower()}
    hosts.discard("")
    candidates = db.query(Asset).filter(Asset.retired == 0).all()
    match = None
    for a in candidates:
        if str(a.hostname or "").strip().lower() in hosts or str(a.name or "").strip().lower() in hosts:
            match = a
            break
    if match is None:
        return None
    now = time.time()
    if link is None:
        db.add(AVDSAssetLink(agent_id=agent.id, asset_id=match.id, linked_by=actor, linked_at=now))
    else:
        link.asset_id = match.id
        link.linked_by = actor
        link.linked_at = now
    db.commit()
    if audit:
        add_telemetry(db, agent.id, "assist", "info",
                      f"auto-linked to CivicShield asset {match.name} (#{match.id}) by hostname/name",
                      {"asset_id": match.id})
        _audit(db, actor, "avds.asset.linked",
               f"agent_id={agent.id} asset_id={match.id} asset_hostname={match.hostname or ''}")
    return match


def create_asset_for_agent(db: Session, agent: AVDSAgent, actor: str) -> Dict[str, Any]:
    """Create a new CivicShield asset from an agent's inventory and bind it."""
    existing = ensure_agent_asset(db, agent, actor=actor)
    if existing is not None:
        return link_info(db, agent.id)
    inv = _loads(agent.inventory_json, {}) or {}
    hostname = (agent.hostname or agent.name or agent.id).strip()[:255]
    os_version = str(inv.get("os_version") or inv.get("os_name") or "").strip()[:120]
    now = time.time()
    asset = Asset(
        name=(agent.name or hostname)[:255],
        kind="workstation" if agent_os(agent) == "windows" else "server",
        hostname=hostname,
        owner="",
        os_name=os_version,
        environment="production",
        zone="central",
        criticality="moderate",
        criticality_reason="Auto-registered from AVDS agent",
        status="operational",
        evidence_json="{}",
        created_at=now,
        updated_at=now,
    )
    db.add(asset)
    db.flush()
    db.add(AVDSAssetLink(agent_id=agent.id, asset_id=asset.id, linked_by=actor, linked_at=now))
    db.commit()
    add_telemetry(db, agent.id, "assist", "info",
                  f"new CivicShield asset {asset.name} (#{asset.id}) created and linked",
                  {"asset_id": asset.id, "by": actor})
    _audit(db, actor, "avds.asset.created",
           f"agent_id={agent.id} asset_id={asset.id} asset_hostname={asset.hostname or ''}")
    return link_info(db, agent.id)


def apply_civicshield_assist(db: Session, agent: AVDSAgent, result: Dict[str, Any],
                             actor: Optional[str] = None) -> Dict[str, Any]:
    """Feed AVDS-collected evidence into CivicShield assets + detection/findings."""
    actor = actor or _session_actor(agent.id)
    ev = result.get("evidence")
    if not isinstance(ev, dict) or not ev:
        return {"linked": False, "reason": "missing_evidence"}
    asset = ensure_agent_asset(db, agent, actor=actor)
    if asset is None:
        add_telemetry(db, agent.id, "assist", "warning",
                      "evidence collected but agent is not linked to a CivicShield asset",
                      {"hint": "bind an asset from the AVDS Agents detail panel"})
        return {"linked": False, "reason": "no_linked_asset",
                "hint": "Bind this agent to a CivicShield asset to feed detection and recovery readiness."}
    evidence = dict(ev)
    collected = evidence.get("collector") if isinstance(evidence.get("collector"), dict) else {}
    now = time.time()
    evidence["collector"] = {
        "source": "avds-agent",
        "version": agent.agent_version,
        "collected_at": float(collected.get("collected_at") or now),
        "hostname": agent.hostname or collected.get("hostname", ""),
        "platform": f"{agent_os(agent)}/{agent.arch}",
        "agent_id": agent.id,
    }
    encoded = _dumps(evidence)
    if len(encoded.encode("utf-8")) > 512_000:
        return {"linked": True, "asset_id": asset.id, "reason": "evidence_too_large"}
    asset.evidence_json = encoded
    asset.updated_at = now
    inv = _loads(agent.inventory_json, {}) or {}
    os_from_ev = str(ev.get("os", {}).get("name") if isinstance(ev.get("os"), dict) else "") or str(inv.get("os_version") or "")
    if os_from_ev:
        asset.os_name = os_from_ev[:120]
    net = ev.get("network") if isinstance(ev.get("network"), dict) else {}
    ip_from_ev = str(net.get("ip_address") or "").strip()
    mac_from_ev = str(net.get("mac_address") or "").strip()
    if ip_from_ev:
        asset.ip_address = ip_from_ev[:64]
    if mac_from_ev:
        asset.mac_address = mac_from_ev[:64]
    db.commit()
    summary: Dict[str, Any] = {}
    try:
        from app import detection as _detection
        run = _detection.run_detection(db, asset_ids=[asset.id], actor=actor,
                                       scope=f"asset:{asset.id}")
        summary = {
            "run_id": run.get("run_id"), "assets": run.get("assets"),
            "results": run.get("results"), "outcomes": run.get("outcomes"),
            "vulnerabilities": run.get("vulnerabilities"),
            "findings": len(run.get("findings") or []),
            "warnings": run.get("warnings", []),
        }
    except Exception as exc:  # noqa: BLE001 - assistance failure must not break job ACK
        summary = {"error": f"detection_failed:{type(exc).__name__}"}
    assist = {"linked": True, "asset_id": asset.id, "asset_name": asset.name,
              "asset_hostname": asset.hostname or "", "assessment": summary}
    add_telemetry(db, agent.id, "assist", "info",
                  f"evidence applied to CivicShield asset {asset.name} (#{asset.id})",
                  {"asset_id": asset.id, "assessment": summary})
    _audit(db, actor, "avds.assist.evidence_applied",
           f"agent_id={agent.id} asset_id={asset.id} run_id={summary.get('run_id')} results={summary.get('results')} findings={summary.get('findings')}")
    return assist


def revoke_agent(db: Session, agent: AVDSAgent, actor: str) -> Dict[str, Any]:
    now = time.time()
    agent.revoked = 1
    agent.revoked_at = now
    agent.status = "revoked"
    agent.public_key = ""
    agent.updated_at = now
    jobs = db.query(AVDSJob).filter(AVDSJob.agent_id == agent.id,
                                    AVDSJob.status.in_(("pending_approval", "queued", "dispatched"))).all()
    for j in jobs:
        j.status = "cancelled"
        j.error = "agent_revoked"
        j.completed_at = now
        j.updated_at = now
    db.commit()
    add_telemetry(db, agent.id, "lifecycle", "warning", "agent identity revoked", {"by": actor})
    _audit(db, actor, "avds.agent.revoked", f"agent_id={agent.id} cancelled_jobs={len(jobs)}")
    return serialize_agent(agent)


def rotate_agent_key(db: Session, agent: AVDSAgent, new_public_key: str) -> Dict[str, Any]:
    try:
        av_crypto.load_public_key_b64(new_public_key)
    except ValueError:
        raise HTTPException(422, "public_key must be a valid Ed25519 public key")
    agent.public_key = new_public_key.strip()
    agent.updated_at = time.time()
    db.commit()
    add_telemetry(db, agent.id, "lifecycle", "info", "agent credential rotated", {})
    _audit(db, _session_actor(agent.id), "avds.agent.credential_rotated", f"agent_id={agent.id}")
    return {"ok": True, "agent_id": agent.id, "server_time": time.time()}


# ---------------------------------------------------------------------------
# Policy bundles
# ---------------------------------------------------------------------------


def _build_policy_doc(agent: AVDSAgent, version: int, now: float, ttl: int) -> Dict[str, Any]:
    cfg = agent_config(agent)
    enabled = agent_enabled_modules(agent)
    modules = {}
    allowed_jobs: List[str] = []
    for mid, mod in av_spec.MODULE_REGISTRY.items():
        modules[mid] = {"enabled": bool(enabled.get(mid)), "version": mod.get("version")}
        if enabled.get(mid):
            allowed_jobs.extend(mod.get("operations", []))
    return {
        "schema": "avds.policy.v1",
        "bundle_id": "pol_" + uuid.uuid4().hex[:16],
        "agent_id": agent.id,
        "version": int(version),
        "issued_at": now,
        "expires_at": now + int(ttl),
        "config": cfg,
        "config_version": agent.desired_config_version,
        "modules": modules,
        "allowed_jobs": sorted(set(allowed_jobs)),
        "enforcement": {
            "actions": list(cfg.get("enforcement_actions", [])),
            "requires_approval": True,
        },
        "min_supported_agent_version": min_supported_version(),
    }


def issue_policy_bundle(db: Session, agent: AVDSAgent, actor: str,
                        version: Optional[int] = None,
                        ttl_seconds: Optional[int] = None) -> AVDSPolicyBundle:
    latest = (db.query(AVDSPolicyBundle).filter(AVDSPolicyBundle.agent_id == agent.id)
              .order_by(AVDSPolicyBundle.version.desc()).first())
    if version is None:
        version = (latest.version + 1) if latest else 1
    ttl = policy_ttl_seconds() if ttl_seconds is None else int(ttl_seconds)
    now = time.time()
    doc = _build_policy_doc(agent, version, now, ttl)
    signature = av_crypto.sign_payload(load_signing_key(), doc)
    row = AVDSPolicyBundle(
        agent_id=agent.id, version=version, bundle_id=doc["bundle_id"],
        policy_json=_dumps(doc), signature=signature, signed_at=now,
        expires_at=now + ttl, created_by=actor, active=1,
    )
    db.add(row)
    agent.desired_policy_version = max(int(agent.desired_policy_version or 0), version)
    agent.updated_at = now
    db.commit()
    db.refresh(row)
    return row


def get_agent_policy(db: Session, agent: AVDSAgent) -> Dict[str, Any]:
    now = time.time()
    latest = (db.query(AVDSPolicyBundle).filter(AVDSPolicyBundle.agent_id == agent.id)
              .order_by(AVDSPolicyBundle.version.desc()).first())
    if latest is None or latest.expires_at <= now + 5:
        latest = issue_policy_bundle(db, agent, actor=_session_actor(agent.id))
    return {"bundle": _loads(latest.policy_json, {}) or {},
            "signature": latest.signature, "server_time": now}


def update_agent_config(db: Session, agent: AVDSAgent, actor: str,
                        patch: Dict[str, Any]) -> Dict[str, Any]:
    if agent.revoked or agent.status == "uninstalled":
        raise HTTPException(409, "agent is not active")
    try:
        clean = av_spec.validate_config(patch or {})
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    merged = agent_config(agent)
    merged.update(clean)
    try:
        merged = av_spec.validate_config(merged)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    agent.config_json = _dumps(merged)
    agent.desired_config_version = int(agent.desired_config_version or 1) + 1
    agent.updated_at = time.time()
    db.commit()
    bundle = issue_policy_bundle(db, agent, actor=actor)
    add_telemetry(db, agent.id, "config", "info", "approved configuration changed",
                  {"config_version": agent.desired_config_version, "changes": clean, "policy_version": bundle.version})
    _audit(db, actor, "avds.agent.config_updated",
           f"agent_id={agent.id} config_version={agent.desired_config_version} keys={sorted(clean)} policy_version={bundle.version}")
    return {"agent": serialize_agent(agent, now=time.time()), "policy_version": bundle.version,
            "bundle_id": bundle.bundle_id, "config_version": agent.desired_config_version}


def update_agent_modules(db: Session, agent: AVDSAgent, actor: str,
                         modules: Dict[str, Any]) -> Dict[str, Any]:
    if agent.revoked or agent.status == "uninstalled":
        raise HTTPException(409, "agent is not active")
    if not isinstance(modules, dict) or not modules:
        raise HTTPException(422, "modules must be a non-empty object")
    current = agent_enabled_modules(agent)
    raw_current = _loads(agent.enabled_modules_json, {}) or {}
    final = {}
    for mid, mod in av_spec.MODULE_REGISTRY.items():
        supported = av_spec.module_supports(mod, agent_os(agent), agent_arch(agent),
                                            agent.agent_version or "0.0.0")
        default = bool(mod.get("default_enabled", False)) if supported else False
        final[mid] = bool(raw_current.get(mid, default)) and supported
    for mid, enabled in modules.items():
        if mid not in av_spec.MODULE_REGISTRY:
            raise HTTPException(422, f"unknown module: {mid}")
        if not isinstance(enabled, bool):
            raise HTTPException(422, f"module {mid} enabled must be boolean")
        mod = av_spec.MODULE_REGISTRY[mid]
        if enabled and not av_spec.module_supports(mod, agent_os(agent), agent_arch(agent),
                                                   agent.agent_version or "0.0.0"):
            raise HTTPException(422, f"module {mid} is not compatible with this agent")
        final[mid] = enabled
    # dependency integrity
    for mid, enabled in final.items():
        if not enabled:
            continue
        for dep in av_spec.MODULE_REGISTRY[mid].get("dependencies", []):
            if not final.get(dep):
                raise HTTPException(409, f"module {mid} requires dependency {dep}")
    agent.enabled_modules_json = _dumps(final)
    agent.updated_at = time.time()
    db.commit()
    bundle = issue_policy_bundle(db, agent, actor=actor)
    add_telemetry(db, agent.id, "config", "info", "capability enablement changed",
                  {"changes": modules, "policy_version": bundle.version})
    _audit(db, actor, "avds.agent.modules_updated",
           f"agent_id={agent.id} changes={_dumps(modules)} policy_version={bundle.version}")
    return {"agent": serialize_agent(agent, now=time.time()), "policy_version": bundle.version,
            "bundle_id": bundle.bundle_id}


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _check_job_allowed(agent: AVDSAgent, job_type: str) -> str:
    if job_type not in av_spec.JOB_TYPES:
        raise HTTPException(422, f"unsupported job type: {job_type}")
    mid = av_spec.job_module(job_type)
    if not mid or mid not in av_spec.MODULE_REGISTRY:
        raise HTTPException(422, f"no module provides {job_type}")
    mod = av_spec.MODULE_REGISTRY[mid]
    if not av_spec.module_supports(mod, agent_os(agent), agent_arch(agent), agent.agent_version or "0.0.0"):
        raise HTTPException(422, f"job {job_type} not supported on this agent platform/version")
    if not agent_enabled_modules(agent).get(mid):
        raise HTTPException(409, f"module {mid} is disabled for agent {agent.id}")
    return mid


def create_job(db: Session, agent: AVDSAgent, job_type: str, params: Any,
               actor: str, idempotency_key: str = "", rollout_id: str = "",
               approved_by: str = "", bypass_approval: bool = False) -> AVDSJob:
    if agent.revoked or agent.status == "uninstalled":
        raise HTTPException(409, "agent is not active")
    try:
        clean_params = av_spec.validate_job_params(job_type, params or {})
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    _check_job_allowed(agent, job_type)
    idem = str(idempotency_key or "").strip()[:128] or None
    if idem:
        existing = (db.query(AVDSJob).filter(AVDSJob.agent_id == agent.id,
                                            AVDSJob.idempotency_key == idem).first())
        if existing is not None:
            return existing
    now = time.time()
    requires = job_type in av_spec.SENSITIVE_JOB_TYPES
    if requires and not bypass_approval:
        status = "pending_approval"
        approved = ""
    else:
        status = "queued"
        approved = approved_by or (actor if requires or bypass_approval else "")
    job = AVDSJob(
        id="job_" + uuid.uuid4().hex[:16], agent_id=agent.id, job_type=job_type,
        params_json=_dumps(clean_params), status=status, requires_approval=1 if requires else 0,
        approved_by=approved, requested_by=actor, idempotency_key=idem,
        rollout_id=rollout_id or "", max_attempts=3, created_at=now, updated_at=now,
    )
    db.add(job)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = None
        if idem:
            existing = (db.query(AVDSJob).filter(AVDSJob.agent_id == agent.id,
                                                AVDSJob.idempotency_key == idem).first())
        if existing:
            return existing
        raise HTTPException(409, "duplicate idempotency key")
    db.refresh(job)
    _audit(db, actor, "avds.job.requested",
           f"job_id={job.id} agent_id={agent.id} type={job_type} status={status}")
    return job


def approve_job(db: Session, job: AVDSJob, actor: str) -> AVDSJob:
    if job.status != "pending_approval":
        raise HTTPException(409, f"job is not awaiting approval (status={job.status})")
    try:
        dual = str(governance.get_setting(db, "governance.require_distinct_approver", "0")) in ("1", "True", "true")
    except Exception:
        dual = False
    if dual and job.requested_by and job.requested_by == actor:
        raise HTTPException(403, "distinct approver required by governance policy")
    job.approved_by = actor
    job.status = "queued"
    job.updated_at = time.time()
    db.commit()
    _audit(db, actor, "avds.job.approved", f"job_id={job.id} agent_id={job.agent_id} type={job.job_type}")
    return job


def reject_job(db: Session, job: AVDSJob, actor: str) -> AVDSJob:
    if job.status != "pending_approval":
        raise HTTPException(409, f"job is not awaiting approval (status={job.status})")
    job.status = "rejected"
    job.error = "rejected_by_approver"
    job.completed_at = time.time()
    job.updated_at = time.time()
    db.commit()
    _audit(db, actor, "avds.job.rejected", f"job_id={job.id} agent_id={job.agent_id}")
    return job


def cancel_job(db: Session, job: AVDSJob, actor: str) -> AVDSJob:
    if job.status not in ("pending_approval", "queued"):
        raise HTTPException(409, f"job cannot be cancelled in status {job.status}")
    job.status = "cancelled"
    job.error = "cancelled_by_admin"
    job.completed_at = time.time()
    job.updated_at = time.time()
    db.commit()
    _audit(db, actor, "avds.job.cancelled", f"job_id={job.id} agent_id={job.agent_id}")
    return job


def poll_jobs_for_agent(db: Session, agent: AVDSAgent, max_jobs: int = 5) -> List[Dict[str, Any]]:
    if agent.revoked or agent.status == "uninstalled":
        raise HTTPException(403, "agent identity revoked")
    now = time.time()
    # requeue expired leases (at-least-once delivery; agents dedupe job ids)
    expired = db.query(AVDSJob).filter(
        AVDSJob.agent_id == agent.id, AVDSJob.status == "dispatched",
        AVDSJob.lease_expires_at < now).all()
    for j in expired:
        if j.attempts >= j.max_attempts:
            j.status = "failed"
            j.error = "lease_expired_max_attempts"
            j.completed_at = now
        else:
            j.status = "queued"
            j.lease_expires_at = 0.0
        j.updated_at = now
    db.commit()
    try:
        limit = max(1, min(20, int(max_jobs)))
    except (TypeError, ValueError):
        limit = 5
    queued = (db.query(AVDSJob).filter(AVDSJob.agent_id == agent.id, AVDSJob.status == "queued")
              .order_by(AVDSJob.created_at.asc()).all())
    out: List[Dict[str, Any]] = []
    lease = job_lease_seconds()
    for job in queued:
        if len(out) >= limit:
            break
        if job.requires_approval and not job.approved_by:
            continue
        if job.rollout_id:
            ro = db.get(AVDSRollout, job.rollout_id)
            if ro is not None:
                if ro.status == "paused":
                    continue
                if ro.status == "cancelled":
                    job.status = "cancelled"
                    job.error = "rollout_cancelled"
                    job.completed_at = now
                    job.updated_at = now
                    db.commit()
                    continue
        job.status = "dispatched"
        job.attempts = int(job.attempts or 0) + 1
        job.dispatched_at = now
        job.lease_expires_at = now + lease
        job.updated_at = now
        if job.job_type in ("AGENT_UPGRADE", "AGENT_ROLLBACK"):
            hist = (db.query(AVDSUpdateHistory).filter(AVDSUpdateHistory.job_id == job.id)
                    .order_by(AVDSUpdateHistory.id.desc()).first())
            if hist is not None and hist.status == "queued":
                hist.status = "dispatched"
                hist.updated_at = now
        out.append({
            "job_id": job.id, "job_type": job.job_type,
            "params": _loads(job.params_json, {}) or {},
            "requires_approval": bool(job.requires_approval),
            "approved": bool(job.approved_by), "approved_by": job.approved_by or "",
            "idempotency_key": job.idempotency_key or "", "created_at": job.created_at,
        })
    db.commit()
    return out


def _update_history_for_result(db: Session, agent: AVDSAgent, job: AVDSJob,
                               status: str, result: Dict[str, Any], error: str) -> None:
    now = time.time()
    hist = (db.query(AVDSUpdateHistory).filter(AVDSUpdateHistory.job_id == job.id)
            .order_by(AVDSUpdateHistory.id.desc()).first())
    if hist is None:
        hist = AVDSUpdateHistory(job_id=job.id, agent_id=agent.id,
                                 release_id=str((_loads(job.params_json, {}) or {}).get("release_id", "")),
                                 rollout_id=job.rollout_id or "", from_version=agent.agent_version,
                                 to_version=str(result.get("to_version") or result.get("current_version") or ""),
                                 status="queued", created_at=now, updated_at=now)
        db.add(hist)
        db.flush()
    if job.job_type == "AGENT_UPGRADE":
        if status == "succeeded":
            hist.status = "activated"
            hist.error = ""
        elif result.get("rolled_back") or result.get("status") == "rolled_back":
            hist.status = "rolled_back"
            hist.error = str(error or result.get("error") or "")
        else:
            hist.status = "failed"
            hist.error = str(error or result.get("error") or "")
    else:  # AGENT_ROLLBACK
        if status == "succeeded":
            hist.status = "rolled_back"
            hist.error = ""
        else:
            hist.status = "failed"
            hist.error = str(error or result.get("error") or "")
    hist.to_version = str(result.get("to_version") or hist.to_version or "")
    if result.get("current_version"):
        agent.agent_version = str(result["current_version"])
    hist.detail_json = _dumps({
        "from_version": result.get("from_version", hist.from_version),
        "to_version": result.get("to_version", hist.to_version),
        "activated": bool(result.get("activated")),
        "rolled_back": bool(result.get("rolled_back")),
        "staged": bool(result.get("staged")),
        "current_version": result.get("current_version", agent.agent_version),
    })
    hist.updated_at = now
    agent.update_status = hist.status
    agent.last_update_error = hist.error if hist.status in ("failed", "rolled_back") else ""
    agent.updated_at = now
    add_telemetry(db, agent.id, "update", "info" if hist.status in ("activated", "rolled_back") else "error",
                  f"agent update {hist.status}", {"job_id": job.id, "release_id": hist.release_id,
                                                 "from": hist.from_version, "to": hist.to_version,
                                                 "error": hist.error}, commit=False)


def _maybe_complete_rollout(db: Session, rollout_id: str) -> None:
    if not rollout_id:
        return
    ro = db.get(AVDSRollout, rollout_id)
    if ro is None or ro.status in ("cancelled",):
        return
    jobs = db.query(AVDSJob).filter(AVDSJob.rollout_id == rollout_id).all()
    if jobs and all(j.status in ("succeeded", "failed", "cancelled", "rejected") for j in jobs):
        ro.status = "completed"
        ro.updated_at = time.time()


def record_job_result(db: Session, agent: AVDSAgent, job_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
    job = db.query(AVDSJob).filter(AVDSJob.id == job_id, AVDSJob.agent_id == agent.id).first()
    if job is None:
        raise HTTPException(404, "job not found for this agent")
    if job.status in ("succeeded", "failed", "cancelled", "rejected"):
        return serialize_job(job)  # idempotent duplicate ack
    if job.requires_approval and not job.approved_by:
        raise HTTPException(403, "sensitive job was not approved")
    status = str(body.get("status") or "")
    if status not in ("succeeded", "failed"):
        raise HTTPException(422, "status must be succeeded or failed")
    result = body.get("result") if isinstance(body.get("result"), dict) else {}
    error = str(body.get("error") or "")[:1000]
    now = time.time()
    job.status = status
    job.result_json = _dumps(result)
    job.error = error if status == "failed" else ""
    job.completed_at = now
    job.updated_at = now
    job.lease_expires_at = 0.0

    if job.job_type in ("AGENT_UPGRADE", "AGENT_ROLLBACK"):
        _update_history_for_result(db, agent, job, status, result, error)
        _maybe_complete_rollout(db, job.rollout_id)
    elif job.job_type == "AGENT_UNINSTALL" and status == "succeeded":
        agent.status = "uninstalled"
        agent.revoked = 1
        agent.revoked_at = now
        agent.uninstall_requested = 0
        agent.public_key = ""
        agent.updated_at = now
        add_telemetry(db, agent.id, "lifecycle", "warning", "agent uninstalled (controlled)", {"job_id": job.id}, commit=False)
    elif job.job_type == "AGENT_RESTART" and status == "succeeded":
        add_telemetry(db, agent.id, "lifecycle", "info", "agent restarted", {"job_id": job.id}, commit=False)
    elif job.job_type == "INVENTORY_REFRESH" and status == "succeeded":
        if isinstance(result.get("inventory"), dict):
            agent.inventory_json = _dumps(result["inventory"])
    elif job.job_type == "POLICY_APPLY" and status == "succeeded":
        try:
            agent.applied_policy_version = int(result.get("policy_version") or agent.applied_policy_version)
        except (TypeError, ValueError):
            pass
    elif job.job_type == "POLICY_SYNC" and status == "succeeded":
        try:
            agent.reported_policy_version = int(result.get("policy_version") or agent.reported_policy_version)
            agent.reported_config_version = int(result.get("config_version") or agent.reported_config_version)
        except (TypeError, ValueError):
            pass
    elif job.job_type == "CONFIGURATION_UPDATE" and status == "succeeded":
        try:
            agent.reported_config_version = int(result.get("config_version") or agent.reported_config_version)
            agent.reported_policy_version = int(result.get("policy_version") or agent.reported_policy_version)
        except (TypeError, ValueError):
            pass
    elif job.job_type == "EVIDENCE_COLLECTION" and status == "succeeded":
        try:
            assist = apply_civicshield_assist(db, agent, result)
            result["civicshield"] = assist
            job.result_json = _dumps(result)
        except Exception as exc:  # noqa: BLE001
            result["civicshield"] = {"linked": False, "reason": f"assist_error:{type(exc).__name__}"}
            job.result_json = _dumps(result)
    if job.job_type in ("COLLECT_SECURITY_EVENTS", "YARA_SCAN", "RESPONSE_ACTION", "FIREWALL_LIST"):
        try:
            from app.aidr import service as aidr_service
            aidr_service.handle_job_result(db, agent, job, status, result, error)
            job.result_json = _dumps(result)
        except Exception as exc:  # noqa: BLE001 - AiDR hook must not break job ACK
            add_telemetry(db, agent.id, "aidr", "error",
                          f"AiDR result handling failed: {type(exc).__name__}",
                          {"job_id": job.id, "detail": str(exc)[:300]}, commit=False)
    if not (job.job_type == "AGENT_UNINSTALL" and status == "succeeded"):
        add_telemetry(db, agent.id, "job", "info" if status == "succeeded" else "error",
                      f"job {job.job_type} {status}", {"job_id": job.id, "error": job.error}, commit=False)
    db.commit()
    _audit(db, _session_actor(agent.id), "avds.job.completed",
           f"job_id={job.id} type={job.job_type} status={status} error={job.error[:120]}")
    return serialize_job(job)


# ---------------------------------------------------------------------------
# Heartbeat / telemetry / authentication
# ---------------------------------------------------------------------------


def handle_heartbeat(db: Session, agent: AVDSAgent, body: Dict[str, Any]) -> Dict[str, Any]:
    now = time.time()
    prev_last = float(agent.last_heartbeat or 0.0)
    was_stale = prev_last > 0 and (now - prev_last) > offline_after_seconds()
    reconnected = bool(body.get("reconnected"))
    agent.last_heartbeat = now
    agent.status = "online" if not agent.revoked else agent.status
    agent.last_contact_status = str(body.get("status") or "online")[:24]
    if body.get("hostname"):
        agent.hostname = str(body["hostname"])[:255]
    if body.get("os"):
        os_n = av_spec.normalize_os(str(body["os"]))
        if os_n in ("linux", "windows"):
            agent.os = os_n
    if body.get("arch"):
        agent.arch = av_spec.normalize_arch(str(body["arch"]))
    new_ver = str(body.get("agent_version") or "")
    if av_spec.valid_version(new_ver):
        if new_ver != agent.agent_version:
            agent.agent_version = new_ver
    if isinstance(body.get("modules"), dict):
        agent.capabilities_json = _dumps(body["modules"])
    if isinstance(body.get("inventory"), dict):
        agent.inventory_json = _dumps(body["inventory"])
    for field, attr in (("policy_version", "reported_policy_version"),
                        ("applied_policy_version", "applied_policy_version"),
                        ("config_version", "reported_config_version")):
        try:
            if body.get(field) is not None:
                setattr(agent, attr, int(body.get(field)))
        except (TypeError, ValueError):
            pass
    agent.updated_at = now
    if reconnected or was_stale:
        secs = body.get("disconnected_seconds") if reconnected else round(now - prev_last, 1)
        add_telemetry(db, agent.id, "lifecycle", "info", "agent reconnected after disconnection",
                      {"disconnected_seconds": secs}, commit=False)
    db.commit()
    cfg = agent_config(agent)
    return {
        "ok": True,
        "server_time": now,
        "policy_version": int(agent.desired_policy_version or 0),
        "config_version": int(agent.desired_config_version or 0),
        "heartbeat_interval_seconds": cfg.get("heartbeat_interval_seconds", 30),
        "poll_interval_seconds": cfg.get("poll_interval_seconds", 10),
        "offline_after_seconds": offline_after_seconds(),
        "revoked": bool(agent.revoked),
    }


def record_agent_telemetry(db: Session, agent: AVDSAgent, body: Dict[str, Any]) -> Dict[str, Any]:
    events = body.get("events") if isinstance(body.get("events"), list) else []
    stored = 0
    now = time.time()
    for ev in events[:100]:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "log")[:32]
        level = str(ev.get("level") or "info")[:16]
        msg = str(ev.get("message") or "")[:1000]
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        db.add(AVDSTelemetry(agent_id=agent.id, kind=kind, level=level,
                             message=msg, data_json=_dumps(data), created_at=now))
        stored += 1
    inv = body.get("inventory")
    if isinstance(inv, dict):
        agent.inventory_json = _dumps(inv)
    agent.last_heartbeat = max(float(agent.last_heartbeat or 0.0), now)
    agent.updated_at = now
    db.commit()
    return {"ok": True, "stored": stored, "server_time": now}


def _auth_fail(reason: str, **context: Any):
    import logging
    try:
        logging.getLogger("uvicorn.error").warning(
            "AVDS auth rejected: %s %s", reason,
            " ".join(f"{k}={v}" for k, v in context.items() if v is not None))
    except Exception:
        pass
    raise HTTPException(401, reason)


def authenticate_agent(db: Session, method: str, path: str, body: bytes,
                       headers: Dict[str, str]) -> AVDSAgent:
    agent_id = str(headers.get("x-avds-agent-id") or "").strip()
    ts_raw = str(headers.get("x-avds-timestamp") or "").strip()
    nonce = str(headers.get("x-avds-nonce") or "").strip()
    signature = str(headers.get("x-avds-signature") or "").strip()
    if not agent_id or not ts_raw or not nonce or not signature:
        _auth_fail("missing_headers", agent_id=agent_id)
    agent = db.get(AVDSAgent, agent_id)
    if agent is None:
        _auth_fail("invalid_agent", agent_id=agent_id)
    if agent.revoked or agent.status in ("revoked", "uninstalled"):
        _auth_fail("revoked", agent_id=agent_id)
    try:
        ts = float(ts_raw)
    except ValueError:
        _auth_fail("bad_timestamp", agent_id=agent_id, ts=ts_raw)
    now = time.time()
    if abs(now - ts) > request_skew_seconds():
        _auth_fail("timestamp_skew", agent_id=agent_id, ts=ts, now=round(now, 1), skew=round(now - ts, 1), allowed=request_skew_seconds())
    if len(nonce) < 8 or len(nonce) > 128:
        _auth_fail("bad_nonce", agent_id=agent_id, nonce_len=len(nonce))
    if not agent.public_key or not av_crypto.verify_request(
            agent.public_key, method, path, ts_raw, nonce, body, signature):
        _auth_fail("bad_signature", agent_id=agent_id, path=path, ts=ts_raw)
    # Replay protection: unique (agent_id, nonce). Verify signature first so
    # unauthenticated callers cannot poison the nonce store.
    existing = (db.query(AVDSRequestNonce).filter(AVDSRequestNonce.agent_id == agent_id,
                                                  AVDSRequestNonce.nonce == nonce).first())
    if existing is not None:
        _auth_fail("replayed_nonce", agent_id=agent_id)
    db.add(AVDSRequestNonce(agent_id=agent_id, nonce=nonce, ts=ts, created_at=now))
    try:
        # opportunistic prune of nonces older than 2x the skew window
        db.query(AVDSRequestNonce).filter(
            AVDSRequestNonce.created_at < now - max(600, request_skew_seconds() * 4)
        ).delete(synchronize_session=False)
        db.commit()
    except IntegrityError:
        db.rollback()
        _auth_fail("replayed_nonce", agent_id=agent_id)
    return agent


# ---------------------------------------------------------------------------
# Releases
# ---------------------------------------------------------------------------


def create_release(db: Session, actor: str, version: str, os_name: str, arch: str,
                   notes: str = "", artifact_b64: Optional[str] = None,
                   compatible_from: str = "", compatible_to: str = "") -> AVDSRelease:
    if not av_spec.valid_version(version):
        raise HTTPException(422, "version must be semver (e.g. 1.2.0)")
    os_n = av_spec.normalize_os(os_name)
    arch_n = av_spec.normalize_arch(arch)
    if os_n not in ("linux", "windows"):
        raise HTTPException(422, "os must be linux or windows")
    if arch_n not in ("x86_64", "arm64"):
        raise HTTPException(422, "arch must be x86_64 or arm64")
    for label, val in (("compatible_from", compatible_from), ("compatible_to", compatible_to)):
        if val and not av_spec.valid_version(val):
            raise HTTPException(422, f"{label} must be semver")
    if compatible_from and compatible_to and av_spec.compare_versions(compatible_from, compatible_to) > 0:
        raise HTTPException(422, "compatible_from must be <= compatible_to")
    now = time.time()
    if artifact_b64:
        try:
            artifact = base64.b64decode(artifact_b64.encode("ascii"), validate=True)
        except Exception:
            raise HTTPException(422, "artifact_base64 is not valid base64")
        if len(artifact) > 8 * 1024 * 1024:
            raise HTTPException(422, "artifact too large (max 8 MB)")
    else:
        pkg = {
            "package": "civicshield-avds-agent", "version": version,
            "os": os_n, "arch": arch_n,
            "modules": {mid: {"version": mod["version"], "operations": mod["operations"]}
                        for mid, mod in av_spec.MODULE_REGISTRY.items()},
            "generated_at": now,
        }
        artifact = av_crypto.canonical_json(pkg)
    release_id = "rel_" + uuid.uuid4().hex[:12]
    sha = av_crypto.sha256_hex(artifact)
    manifest = {
        "schema": "avds.release.v1",
        "release_id": release_id,
        "version": version,
        "os": os_n,
        "arch": arch_n,
        "sha256": sha,
        "size": len(artifact),
        "compatible_from": compatible_from or "",
        "compatible_to": compatible_to or "",
        "notes": str(notes or "")[:500],
        "created_at": now,
        "created_by": actor,
    }
    signature = av_crypto.sign_payload(load_signing_key(), manifest)
    row = AVDSRelease(
        id=release_id, version=version, os=os_n, arch=arch_n, notes=str(notes or "")[:500],
        artifact_b64=base64.b64encode(artifact).decode("ascii"), sha256=sha, size=len(artifact),
        manifest_json=_dumps(manifest), signature=signature,
        compatible_from=compatible_from or "", compatible_to=compatible_to or "",
        created_by=actor, created_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, actor, "avds.release.created",
           f"release_id={release_id} version={version} os={os_n} arch={arch_n} sha256={sha[:16]}")
    return row


def release_manifest(row: AVDSRelease) -> Dict[str, Any]:
    return {"manifest": _loads(row.manifest_json, {}) or {}, "signature": row.signature}


def release_artifact_bytes(row: AVDSRelease) -> bytes:
    try:
        return base64.b64decode(row.artifact_b64.encode("ascii"))
    except Exception:
        return b""


# ---------------------------------------------------------------------------
# Rollouts
# ---------------------------------------------------------------------------


def release_compatible(agent: AVDSAgent, release: AVDSRelease) -> Tuple[bool, str]:
    if agent.revoked or agent.status == "uninstalled":
        return False, "agent_revoked_or_uninstalled"
    if agent_os(agent) != release.os:
        return False, "incompatible_os"
    if av_spec.arch_family(agent.arch or "") != av_spec.arch_family(release.arch or ""):
        return False, "incompatible_arch"
    try:
        if release.compatible_from and av_spec.compare_versions(agent.agent_version, release.compatible_from) < 0:
            return False, "agent_version_too_old"
        if release.compatible_to and av_spec.compare_versions(agent.agent_version, release.compatible_to) > 0:
            return False, "agent_version_too_new"
        if av_spec.compare_versions(agent.agent_version, release.version) >= 0:
            return False, "already_at_or_above_version"
    except ValueError:
        return False, "invalid_agent_version"
    return True, ""


def _history_for_job(db: Session, job: AVDSJob, agent: AVDSAgent, release: AVDSRelease) -> None:
    now = time.time()
    db.add(AVDSUpdateHistory(
        job_id=job.id, agent_id=agent.id, release_id=release.id, rollout_id=job.rollout_id or "",
        from_version=agent.agent_version, to_version=release.version, status="queued",
        created_at=now, updated_at=now,
    ))


def create_rollout(db: Session, actor: str, name: str, release_id: str, mode: str,
                   agent_ids: Optional[List[str]] = None, group_name: str = "",
                   canary_count: int = 1) -> Dict[str, Any]:
    release = db.get(AVDSRelease, release_id)
    if release is None:
        raise HTTPException(404, "release not found")
    if mode not in ("single", "selected", "group", "canary", "full"):
        raise HTTPException(422, "mode must be single, selected, group, canary or full")
    agent_ids = [str(x) for x in (agent_ids or [])]
    all_agents = db.query(AVDSAgent).order_by(AVDSAgent.enrolled_at.asc()).all()
    by_id = {a.id: a for a in all_agents}

    if mode == "single":
        if len(agent_ids) != 1:
            raise HTTPException(422, "single rollout requires exactly one agent id")
        requested = [by_id.get(agent_ids[0])]
        if requested[0] is None:
            raise HTTPException(404, f"agent not found: {agent_ids[0]}")
    elif mode == "selected":
        if not agent_ids:
            raise HTTPException(422, "selected rollout requires agent_ids")
        requested = []
        for aid in agent_ids:
            if aid not in by_id:
                raise HTTPException(404, f"agent not found: {aid}")
            requested.append(by_id[aid])
    elif mode == "group":
        if not group_name:
            raise HTTPException(422, "group rollout requires group_name")
        requested = [a for a in all_agents if a.group_name == group_name]
        if not requested:
            raise HTTPException(422, f"no agents in group {group_name}")
    elif mode == "canary":
        if agent_ids:
            requested = []
            for aid in agent_ids:
                if aid not in by_id:
                    raise HTTPException(404, f"agent not found: {aid}")
                requested.append(by_id[aid])
        else:
            try:
                n = max(1, int(canary_count))
            except (TypeError, ValueError):
                raise HTTPException(422, "canary_count must be an integer")
            active = [a for a in all_agents if not a.revoked and a.status != "uninstalled"]
            requested = active[:n]
            if not requested:
                raise HTTPException(422, "no active agents for canary rollout")
    else:  # full
        requested = [a for a in all_agents if not a.revoked and a.status != "uninstalled"]
        if not requested:
            raise HTTPException(422, "no active agents")

    targets: List[AVDSAgent] = []
    skipped: List[Dict[str, str]] = []
    for a in requested:
        ok, reason = release_compatible(a, release)
        if ok:
            targets.append(a)
        else:
            skipped.append({"agent_id": a.id, "reason": reason})
    if not targets:
        raise HTTPException(422, {"message": "no compatible agents for release", "skipped": skipped})

    now = time.time()
    rollout_id = "rol_" + uuid.uuid4().hex[:12]
    selector = {"agent_ids": agent_ids, "group_name": group_name,
                "canary_count": canary_count if mode == "canary" else 0,
                "promoted": False, "skipped": skipped}
    ro = AVDSRollout(id=rollout_id, name=str(name or f"{mode} rollout {release.version}")[:160],
                     release_id=release.id, mode=mode, status="active",
                     targets_json=_dumps([a.id for a in targets]), selector_json=_dumps(selector),
                     created_by=actor, created_at=now, updated_at=now)
    db.add(ro)
    db.commit()
    # Upgrades require update.self enabled and compatible; enforce per-agent check.
    created_jobs = []
    for a in targets:
        try:
            _check_job_allowed(a, "AGENT_UPGRADE")
        except HTTPException as exc:
            skipped.append({"agent_id": a.id, "reason": str(exc.detail)})
            continue
        job = create_job(db, a, "AGENT_UPGRADE", {"release_id": release.id}, actor,
                         rollout_id=rollout_id, approved_by=actor, bypass_approval=True)
        _history_for_job(db, job, a, release)
        created_jobs.append(job)
    db.commit()
    if not created_jobs:
        ro.status = "failed"
        ro.updated_at = time.time()
        db.commit()
        raise HTTPException(422, {"message": "no agent could receive the upgrade (module disabled or incompatible)", "skipped": skipped})
    ro.targets_json = _dumps([j.agent_id for j in created_jobs])
    selector["skipped"] = skipped
    ro.selector_json = _dumps(selector)
    ro.updated_at = time.time()
    db.commit()
    add_telemetry_for_agents(db, [j.agent_id for j in created_jobs], "update", "info",
                             f"upgrade rollout queued: {release.version}",
                             {"rollout_id": rollout_id, "release_id": release.id})
    _audit(db, actor, "avds.rollout.created",
           f"rollout_id={rollout_id} mode={mode} release_id={release.id} targets={len(created_jobs)} skipped={len(skipped)}")
    db.refresh(ro)
    out = serialize_rollout(db, ro)
    out["skipped"] = skipped
    return out


def add_telemetry_for_agents(db: Session, agent_ids: Iterable[str], kind: str,
                             level: str, message: str, data: Any = None) -> None:
    for aid in agent_ids:
        add_telemetry(db, aid, kind, level, message, data, commit=False)
    db.commit()


def pause_rollout(db: Session, ro: AVDSRollout, actor: str) -> Dict[str, Any]:
    if ro.status != "active":
        raise HTTPException(409, f"rollout cannot be paused in status {ro.status}")
    ro.status = "paused"
    ro.updated_at = time.time()
    db.commit()
    _audit(db, actor, "avds.rollout.paused", f"rollout_id={ro.id}")
    return serialize_rollout(db, ro)


def resume_rollout(db: Session, ro: AVDSRollout, actor: str) -> Dict[str, Any]:
    if ro.status != "paused":
        raise HTTPException(409, f"rollout cannot be resumed in status {ro.status}")
    ro.status = "active"
    ro.updated_at = time.time()
    db.commit()
    _audit(db, actor, "avds.rollout.resumed", f"rollout_id={ro.id}")
    return serialize_rollout(db, ro)


def cancel_rollout(db: Session, ro: AVDSRollout, actor: str) -> Dict[str, Any]:
    if ro.status in ("cancelled", "completed"):
        raise HTTPException(409, f"rollout already {ro.status}")
    now = time.time()
    ro.status = "cancelled"
    ro.updated_at = now
    jobs = db.query(AVDSJob).filter(AVDSJob.rollout_id == ro.id,
                                    AVDSJob.status.in_(("pending_approval", "queued"))).all()
    for j in jobs:
        j.status = "cancelled"
        j.error = "rollout_cancelled"
        j.completed_at = now
        j.updated_at = now
        hist = db.query(AVDSUpdateHistory).filter(AVDSUpdateHistory.job_id == j.id).first()
        if hist is not None and hist.status in ("queued",):
            hist.status = "cancelled"
            hist.error = "rollout_cancelled"
            hist.updated_at = now
    db.commit()
    _audit(db, actor, "avds.rollout.cancelled", f"rollout_id={ro.id} cancelled_jobs={len(jobs)}")
    return serialize_rollout(db, ro)


def promote_rollout(db: Session, ro: AVDSRollout, actor: str) -> Dict[str, Any]:
    if ro.mode not in ("canary", "group", "selected"):
        raise HTTPException(409, "only staged rollouts can be promoted")
    if ro.status not in ("active", "paused"):
        raise HTTPException(409, f"rollout cannot be promoted in status {ro.status}")
    selector = _loads(ro.selector_json, {}) or {}
    if selector.get("promoted"):
        raise HTTPException(409, "rollout already promoted")
    targets = set(_loads(ro.targets_json, []) or [])
    release = db.get(AVDSRelease, ro.release_id)
    if release is None:
        raise HTTPException(404, "release not found")
    all_agents = db.query(AVDSAgent).order_by(AVDSAgent.enrolled_at.asc()).all()
    created = []
    skipped = list(selector.get("skipped", []))
    for a in all_agents:
        if a.id in targets:
            continue
        ok, reason = release_compatible(a, release)
        if not ok:
            skipped.append({"agent_id": a.id, "reason": reason})
            continue
        try:
            _check_job_allowed(a, "AGENT_UPGRADE")
        except HTTPException as exc:
            skipped.append({"agent_id": a.id, "reason": str(exc.detail)})
            continue
        job = create_job(db, a, "AGENT_UPGRADE", {"release_id": release.id}, actor,
                         rollout_id=ro.id, approved_by=actor, bypass_approval=True)
        _history_for_job(db, job, a, release)
        created.append(job)
        targets.add(a.id)
    selector["promoted"] = True
    selector["skipped"] = skipped
    ro.selector_json = _dumps(selector)
    ro.targets_json = _dumps(sorted(targets))
    ro.updated_at = time.time()
    db.commit()
    _audit(db, actor, "avds.rollout.promoted", f"rollout_id={ro.id} added_targets={len(created)}")
    out = serialize_rollout(db, ro)
    out["added_targets"] = [j.agent_id for j in created]
    out["skipped"] = skipped
    return out


# ---------------------------------------------------------------------------
# Overview / listing helpers
# ---------------------------------------------------------------------------


def overview(db: Session) -> Dict[str, Any]:
    now = time.time()
    agents = db.query(AVDSAgent).all()
    statuses = [effective_status(a, now) for a in agents]
    counts = {k: statuses.count(k) for k in ("online", "offline", "revoked", "uninstalled")}
    job_counts = {}
    for status in ("pending_approval", "queued", "dispatched", "succeeded", "failed", "rejected", "cancelled"):
        job_counts[status] = db.query(AVDSJob).filter(AVDSJob.status == status).count()
    errors = (db.query(AVDSTelemetry).filter(AVDSTelemetry.level == "error")
              .order_by(AVDSTelemetry.id.desc()).limit(10).all())
    failed_updates = (db.query(AVDSUpdateHistory).filter(AVDSUpdateHistory.status.in_(("failed", "rolled_back")))
                      .order_by(AVDSUpdateHistory.id.desc()).limit(10).all())
    return {
        "generated_at": now,
        "agents": {"total": len(agents), **counts},
        "jobs": job_counts,
        "releases": db.query(AVDSRelease).count(),
        "rollouts": {
            "active": db.query(AVDSRollout).filter(AVDSRollout.status == "active").count(),
            "paused": db.query(AVDSRollout).filter(AVDSRollout.status == "paused").count(),
        },
        "recent_errors": [serialize_telemetry(e) for e in errors],
        "recent_update_failures": [serialize_update(u) for u in failed_updates],
        "min_supported_agent_version": min_supported_version(),
        "offline_after_seconds": offline_after_seconds(),
        "policy_ttl_seconds": policy_ttl_seconds(),
        "signing_public_key": signing_public_key_b64(),
        "module_registry": av_spec.registry_public(),
        "job_types": list(av_spec.JOB_TYPES),
        "sensitive_job_types": sorted(av_spec.SENSITIVE_JOB_TYPES),
        "enforcement_actions": list(av_spec.ENFORCEMENT_ACTIONS),
        "config_schema": av_spec.CONFIG_KEYS,
    }


def agent_detail(db: Session, agent: AVDSAgent) -> Dict[str, Any]:
    data = serialize_agent(agent)
    jobs = (db.query(AVDSJob).filter(AVDSJob.agent_id == agent.id)
            .order_by(AVDSJob.created_at.desc()).limit(50).all())
    updates = (db.query(AVDSUpdateHistory).filter(AVDSUpdateHistory.agent_id == agent.id)
               .order_by(AVDSUpdateHistory.id.desc()).limit(50).all())
    telemetry = (db.query(AVDSTelemetry).filter(AVDSTelemetry.agent_id == agent.id)
                 .order_by(AVDSTelemetry.id.desc()).limit(100).all())
    policies = (db.query(AVDSPolicyBundle).filter(AVDSPolicyBundle.agent_id == agent.id)
                .order_by(AVDSPolicyBundle.version.desc()).limit(20).all())
    data["jobs"] = [serialize_job(j) for j in jobs]
    data["updates"] = [serialize_update(u) for u in updates]
    data["telemetry"] = [serialize_telemetry(t) for t in reversed(telemetry)]
    data["asset"] = link_info(db, agent.id)
    data["policies"] = [{
        "version": p.version, "bundle_id": p.bundle_id, "signed_at": p.signed_at,
        "expires_at": p.expires_at, "created_by": p.created_by, "active": bool(p.active),
        "bundle": _loads(p.policy_json, {}) or {}, "signature": p.signature,
    } for p in policies]
    data["offline_after_seconds"] = offline_after_seconds()
    return data
