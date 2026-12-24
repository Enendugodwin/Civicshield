"""FastAPI routes for AVDS: admin/operator management + agent protocol."""
from __future__ import annotations

import base64
import io
import os
import json
import pathlib
import re
import shlex
import time
import uuid
import zipfile
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import governance
from app.avds import service
from app.avds.models import (
    AVDSAgent, AVDSEnrollmentToken, AVDSJob, AVDSRelease, AVDSRollout,
    AVDSTelemetry, AVDSUpdateHistory,
)
from app.database import get_db
from app.security import require_role, role_of

router = APIRouter(prefix="/api/avds", tags=["avds"])


# ---------------------------------------------------------------------------
# Auth helpers (demo role headers shared with the rest of CivicShield)
# ---------------------------------------------------------------------------


def _actor(request: Request, minimum: str) -> str:
    auth = request.headers.get("authorization")
    x_role = request.headers.get("x-role")
    role = role_of(auth, x_role)
    require_role(minimum, role)
    return governance.actor_of(auth, x_role, request.headers.get("x-user"))


def _parse_json(body: bytes) -> Dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(422, "invalid JSON body")
    if not isinstance(data, dict):
        raise HTTPException(422, "JSON body must be an object")
    return data


def _get_agent(db: Session, agent_id: str) -> AVDSAgent:
    agent = db.get(AVDSAgent, agent_id)
    if agent is None:
        raise HTTPException(404, "agent not found")
    return agent


# ---------------------------------------------------------------------------
# Management API (GUI)
# ---------------------------------------------------------------------------


class TokenIn(BaseModel):
    label: str = Field(default="", max_length=120)
    ttl_seconds: int = Field(default=900, ge=60, le=3600)
    max_uses: int = Field(default=1, ge=1, le=100)
    group_name: str = Field(default="default", max_length=64)
    note: str = Field(default="", max_length=500)


class ConfigIn(BaseModel):
    config: Dict[str, Any]


class ModulesIn(BaseModel):
    modules: Dict[str, bool]


class JobIn(BaseModel):
    job_type: str
    params: Dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(default="", max_length=128)


class TerminalIn(BaseModel):
    command: str = Field(min_length=1, max_length=4000)
    timeout_seconds: int = Field(default=30, ge=1, le=60)


class ReleaseIn(BaseModel):
    version: str
    os: str
    arch: str
    notes: str = Field(default="", max_length=500)
    artifact_base64: Optional[str] = None
    compatible_from: str = Field(default="", max_length=32)
    compatible_to: str = Field(default="", max_length=32)


class RolloutIn(BaseModel):
    name: str = Field(default="", max_length=160)
    release_id: str
    mode: str = "single"
    agent_ids: List[str] = Field(default_factory=list)
    group_name: str = Field(default="", max_length=64)
    canary_count: int = Field(default=1, ge=1, le=100)


class BindAssetIn(BaseModel):
    asset_id: int = Field(ge=1)


@router.get("/overview")
def api_overview(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    data = service.overview(db)
    data["public_url"] = os.getenv("CIVICSHIELD_PUBLIC_URL", "").rstrip("/")
    return data


AGENT_PACKAGE_README = r"""CivicShield AVDS endpoint agent package
======================================

Contents:
  avds_agent/                    Python agent package (outbound-only HTTPS)
  deploy/agent/install-linux.sh  Linux systemd installer
  deploy/agent/install-windows.ps1 Windows Scheduled Task installer
  deploy/agent/README.md         Detailed deployment notes

Quick install:
1. Create a one-time enrollment token in CivicShield under AVDS Agents.
2. Extract this archive on the managed host (Python 3.10+ required).

Linux (from the extracted folder):
  chmod +x deploy/agent/install-linux.sh
  sudo ./deploy/agent/install-linux.sh --api http://YOUR-CIVICSHIELD-HOST:8080 --token avds_enroll_... --name HOSTNAME --group default

Windows (Administrator PowerShell, from the extracted folder):
  .\deploy\agent\install-windows.ps1 -Api http://YOUR-CIVICSHIELD-HOST:8080 -Token avds_enroll_... -Name HOSTNAME -Group default

The agent connects outbound only over HTTPS and needs no inbound ports.
"""


@router.get("/agent-package")
def api_agent_package(request: Request):
    """Download the deployable AVDS agent package (agent + installers)."""
    _actor(request, "viewer")
    root = pathlib.Path(__file__).resolve().parents[3]
    agent_dir = root / "avds_agent"
    deploy_dir = root / "deploy" / "agent"
    if not agent_dir.is_dir():
        raise HTTPException(404, "agent package is not available on this server")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(agent_dir.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                continue
            zf.write(path, "avds_agent/" + path.relative_to(agent_dir).as_posix())
        for name in ("install-linux.sh", "install-windows.ps1", "README.md"):
            path = deploy_dir / name
            if path.is_file():
                zf.write(path, "deploy/agent/" + name)
        zf.writestr("AGENT-PACKAGE-README.txt", AGENT_PACKAGE_README)
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="civicshield-avds-agent.zip"'},
    )


WINDOWS_PAYLOAD_MARKER = b"CIVICSHIELD_AVDS_PAYLOAD_V1_7f3a9c"


def _agent_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[3]


def _current_agent_version() -> str:
    spec = _agent_root() / "avds_agent" / "spec.py"
    try:
        m = re.search(r'AGENT_VERSION\s*=\s*"([^"]+)"', spec.read_text(encoding="utf-8"))
        if m:
            return m.group(1)
    except OSError:
        pass
    return "1.0.0"


def _version_key(v: str):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[^0-9]+", v) if x)


def _available_versions(db: Session) -> List[str]:
    versions = {_current_agent_version()}
    try:
        for (version,) in db.query(AVDSRelease.version).distinct().all():
            if version:
                versions.add(str(version))
    except Exception:
        pass
    return sorted(versions, key=_version_key, reverse=True)


def _validated_version(db: Session, requested: str) -> str:
    versions = _available_versions(db)
    version = (requested or "").strip()
    if not version:
        return versions[0] if versions else _current_agent_version()
    if not re.fullmatch(r"[0-9A-Za-z._-]{1,32}", version):
        raise HTTPException(422, "invalid version")
    if version not in versions:
        raise HTTPException(404, f"version {version} is not available")
    return version


def _agent_zip_bytes(version: str, embedded: Optional[Dict[str, Any]] = None) -> bytes:
    root = _agent_root()
    agent_dir = root / "avds_agent"
    deploy_dir = root / "deploy" / "agent"
    if not agent_dir.is_dir():
        raise HTTPException(404, "agent package is not available on this server")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(agent_dir.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo"):
                continue
            rel = path.relative_to(agent_dir).as_posix()
            data = path.read_bytes()
            if rel == "spec.py":
                data = re.sub(
                    rb'AGENT_VERSION\s*=\s*"[^"]+"',
                    f'AGENT_VERSION = "{version}"'.encode("ascii"),
                    data,
                    count=1,
                )
            zf.writestr("avds_agent/" + rel, data)
        for name in ("install-linux.sh", "install-windows.ps1", "README.md"):
            path = deploy_dir / name
            if path.is_file():
                zf.write(path, "deploy/agent/" + name)
        zf.writestr(
            "AGENT-PACKAGE-README.txt",
            AGENT_PACKAGE_README.replace("CivicShield AVDS endpoint agent package",
                                         f"CivicShield AVDS endpoint agent package v{version}"),
        )
        if embedded:
            zf.writestr("deploy/agent/embedded-config.json", json.dumps(embedded, indent=2, sort_keys=True))
    return buf.getvalue()


def _linux_installer_script(version: str, embedded: Optional[Dict[str, Any]] = None) -> bytes:
    payload = base64.b64encode(_agent_zip_bytes(version, embedded)).decode("ascii")
    defaults = ""
    if embedded:
        args = [
            "--api", str(embedded.get("api_url") or ""),
            "--token", str(embedded.get("token") or ""),
            "--name", str(embedded.get("name") or ""),
            "--group", str(embedded.get("group") or "default"),
        ]
        defaults = "if [[ $# -eq 0 ]]; then set -- " + " ".join(shlex.quote(a) for a in args) + "; fi\n"
    script = f"""#!/usr/bin/env bash
# CivicShield AVDS agent installer v{version} (Linux x86_64/arm64)
# The connection details are embedded; just run: sudo ./civicshield-avds-agent-{version}-linux-x86_64.sh
# Optional overrides: --api URL --token TOKEN --name NAME --group GROUP
set -euo pipefail
if [[ "$(id -u)" -ne 0 ]]; then
  if command -v sudo >/dev/null 2>&1; then exec sudo -- "$0" "$@"; fi
  echo "Run as root (sudo)." >&2; exit 1
fi
{defaults}if ! command -v python3 >/dev/null 2>&1; then echo "python3 is required." >&2; exit 1; fi
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf '%s' '{payload}' | base64 -d > "$TMP/agent.zip"
python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$TMP/agent.zip" "$TMP/pkg"
set +e
bash "$TMP/pkg/deploy/agent/install-linux.sh" --source-dir "$TMP/pkg" "$@"
rc=$?
exit $rc
"""
    return script.encode("utf-8")


def _windows_installer_exe(version: str, embedded: Optional[Dict[str, Any]] = None) -> bytes:
    template_path = _agent_root() / "deploy" / "agent" / "windows-bootstrapper.exe"
    if not template_path.is_file():
        raise HTTPException(404, "Windows installer template is not available on this server")
    return template_path.read_bytes() + WINDOWS_PAYLOAD_MARKER + _agent_zip_bytes(version, embedded)


def _public_base_url(request: Request) -> str:
    configured = os.getenv("CIVICSHIELD_PUBLIC_URL", "").strip().rstrip("/")
    if configured:
        return configured
    return str(request.base_url).rstrip("/")


def _installer_embedded_config(request: Request, token: str, agent_name: str, group: str) -> Optional[Dict[str, Any]]:
    token = (token or "").strip()
    if not token:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{8,300}", token):
        raise HTTPException(422, "invalid enrollment token format")
    name = re.sub(r"[\x00-\x1f]", "", agent_name or "").strip()[:120]
    grp = re.sub(r"[\x00-\x1f]", "", group or "").strip()[:64] or "default"
    return {"api_url": _public_base_url(request), "token": token, "name": name, "group": grp}


@router.get("/agent-versions")
def api_agent_versions(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    versions = _available_versions(db)
    return [
        {"version": v, "latest": i == 0, "platforms": ["windows", "linux"]}
        for i, v in enumerate(versions)
    ]


@router.get("/agent-installer")
def api_agent_installer(request: Request, os: str = "linux", version: str = "",
                        token: str = "", agent_name: str = "", group: str = "",
                        db: Session = Depends(get_db)):
    """Download a platform installer (.sh for Linux, .exe for Windows).

    When an enrollment token is supplied, the API URL, token, agent name and
    group are embedded in the installer so the user only has to run it.
    """
    _actor(request, "viewer")
    platform = os.strip().lower()
    if platform in ("win", "windows", "exe"):
        platform = "windows"
    elif platform in ("linux", "sh"):
        platform = "linux"
    else:
        raise HTTPException(422, "os must be linux or windows")
    ver = _validated_version(db, version)
    embedded = _installer_embedded_config(request, token, agent_name, group)
    if platform == "windows":
        content = _windows_installer_exe(ver, embedded)
        filename = f"civicshield-avds-agent-{ver}-windows-x86_64.exe"
        media = "application/vnd.microsoft.portable-executable"
    else:
        content = _linux_installer_script(ver, embedded)
        filename = f"civicshield-avds-agent-{ver}-linux-x86_64.sh"
        media = "application/x-sh"
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/agents")
def api_agents(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    now = time.time()
    agents = db.query(AVDSAgent).order_by(AVDSAgent.enrolled_at.desc()).all()
    out = []
    for a in agents:
        d = service.serialize_agent(a, now)
        d["asset"] = service.link_info(db, a.id)
        out.append(d)
    return out


@router.get("/agents/{agent_id}")
def api_agent_detail(agent_id: str, request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    return service.agent_detail(db, _get_agent(db, agent_id))


@router.post("/agents/{agent_id}/bind-asset")
def api_agent_bind_asset(agent_id: str, body: BindAssetIn, request: Request,
                         db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    agent = _get_agent(db, agent_id)
    return service.bind_agent_asset(db, agent, body.asset_id, actor)


@router.post("/agents/{agent_id}/create-asset", status_code=201)
def api_agent_create_asset(agent_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    agent = _get_agent(db, agent_id)
    return service.create_asset_for_agent(db, agent, actor)


@router.post("/enrollment-tokens", status_code=201)
def api_create_token(body: TokenIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    return service.create_enrollment_token(db, actor, label=body.label, ttl_seconds=body.ttl_seconds,
                                           max_uses=body.max_uses, group_name=body.group_name,
                                           note=body.note)


@router.get("/enrollment-tokens")
def api_list_tokens(request: Request, db: Session = Depends(get_db)):
    _actor(request, "admin")
    rows = db.query(AVDSEnrollmentToken).order_by(AVDSEnrollmentToken.id.desc()).limit(50).all()
    return [{"id": r.id, "label": r.label, "group_name": r.group_name, "created_by": r.created_by,
             "created_at": r.created_at, "expires_at": r.expires_at, "max_uses": r.max_uses,
             "uses": r.uses, "revoked": bool(r.revoked), "note": r.note} for r in rows]


@router.post("/agents/{agent_id}/revoke")
def api_revoke_agent(agent_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    return service.revoke_agent(db, _get_agent(db, agent_id), actor)


@router.patch("/agents/{agent_id}/config")
def api_agent_config(agent_id: str, body: ConfigIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    return service.update_agent_config(db, _get_agent(db, agent_id), actor, body.config)


@router.patch("/agents/{agent_id}/modules")
def api_agent_modules(agent_id: str, body: ModulesIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    return service.update_agent_modules(db, _get_agent(db, agent_id), actor, body.modules)


@router.post("/agents/{agent_id}/policy/refresh")
def api_agent_policy_refresh(agent_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    agent = _get_agent(db, agent_id)
    job = service.create_job(db, agent, "POLICY_SYNC", {}, actor,
                             idempotency_key=f"policy-refresh-{int(time.time() * 1000)}")
    return service.serialize_job(job)


@router.post("/agents/{agent_id}/jobs", status_code=201)
def api_agent_job_create(agent_id: str, body: JobIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    agent = _get_agent(db, agent_id)
    job = service.create_job(db, agent, body.job_type, body.params, actor,
                             idempotency_key=body.idempotency_key)
    return service.serialize_job(job)


@router.post("/agents/{agent_id}/terminal", status_code=201)
def api_agent_terminal(agent_id: str, body: TerminalIn, request: Request, db: Session = Depends(get_db)):
    """Admin-only Live Terminal: run one command on the enrolled agent.

    Commands are delivered through the existing signed job channel; the agent
    executes them via the terminal.remote capability, requires approval and
    everything is audit-logged.
    """
    actor = _actor(request, "admin")
    agent = _get_agent(db, agent_id)
    job = service.create_job(
        db, agent, "SHELL_COMMAND",
        {"command": body.command, "timeout_seconds": body.timeout_seconds},
        actor, idempotency_key="term-" + uuid.uuid4().hex,
        approved_by=actor, bypass_approval=True,
    )
    service._audit(db, actor, "avds.terminal.exec",
                   f"agent_id={agent.id} job_id={job.id} command={body.command[:500]}")
    return service.serialize_job(job)


@router.post("/agents/{agent_id}/restart")
def api_agent_restart(agent_id: str, request: Request, db: Session = Depends(get_db)):
    """Admin requests are queued immediately; operator requests await admin approval."""
    role = role_of(request.headers.get("authorization"), request.headers.get("x-role"))
    require_role("operator", role)
    actor = governance.actor_of(request.headers.get("authorization"),
                                request.headers.get("x-role"), request.headers.get("x-user"))
    agent = _get_agent(db, agent_id)
    is_admin = role == "admin"
    job = service.create_job(db, agent, "AGENT_RESTART", {}, actor,
                             approved_by=actor if is_admin else "",
                             bypass_approval=is_admin)
    return service.serialize_job(job)


@router.post("/agents/{agent_id}/rollback")
def api_agent_rollback(agent_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    agent = _get_agent(db, agent_id)
    job = service.create_job(db, agent, "AGENT_ROLLBACK", {}, actor,
                             approved_by=actor, bypass_approval=True)
    return service.serialize_job(job)


@router.post("/agents/{agent_id}/uninstall")
def api_agent_uninstall(agent_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    agent = _get_agent(db, agent_id)
    job = service.create_job(db, agent, "AGENT_UNINSTALL", {"confirm": True}, actor,
                             approved_by=actor, bypass_approval=True)
    agent.uninstall_requested = 1
    agent.updated_at = time.time()
    db.commit()
    service.add_telemetry(db, agent.id, "lifecycle", "warning", "controlled uninstall requested",
                          {"job_id": job.id, "by": actor})
    service._audit(db, actor, "avds.agent.uninstall_requested", f"agent_id={agent.id} job_id={job.id}")
    return service.serialize_job(job)


@router.get("/agents/{agent_id}/telemetry")
def api_agent_telemetry(agent_id: str, request: Request, limit: int = 100,
                        db: Session = Depends(get_db)):
    _actor(request, "viewer")
    _get_agent(db, agent_id)
    limit = max(1, min(500, limit))
    rows = (db.query(AVDSTelemetry).filter(AVDSTelemetry.agent_id == agent_id)
            .order_by(AVDSTelemetry.id.desc()).limit(limit).all())
    return [service.serialize_telemetry(r) for r in reversed(rows)]


@router.get("/jobs")
def api_jobs(request: Request, agent_id: str = "", status: str = "", limit: int = 200,
             db: Session = Depends(get_db)):
    _actor(request, "viewer")
    q = db.query(AVDSJob)
    if agent_id:
        q = q.filter(AVDSJob.agent_id == agent_id)
    if status:
        q = q.filter(AVDSJob.status == status)
    rows = q.order_by(AVDSJob.created_at.desc()).limit(max(1, min(500, limit))).all()
    return [service.serialize_job(j) for j in rows]


class PurgeJobsIn(BaseModel):
    statuses: List[str] = Field(default_factory=lambda: ["failed", "cancelled", "rejected"])


@router.post("/jobs/purge")
def api_jobs_purge(body: PurgeJobsIn, request: Request, db: Session = Depends(get_db)):
    """Admin cleanup for stale failed/cancelled/rejected jobs (audit history is kept)."""
    actor = _actor(request, "admin")
    allowed = {"failed", "cancelled", "rejected"}
    statuses = [s for s in (body.statuses or []) if s in allowed]
    if not statuses:
        raise HTTPException(422, "statuses must include failed, cancelled or rejected")
    q = db.query(AVDSJob).filter(AVDSJob.status.in_(statuses))
    count = q.count()
    if count:
        q.delete(synchronize_session=False)
        db.commit()
        service._audit(db, actor, "avds.jobs.purged",
                       f"statuses={','.join(statuses)} count={count}")
    return {"purged": count, "statuses": statuses}


@router.get("/jobs/{job_id}")
def api_job_detail(job_id: str, request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    job = db.get(AVDSJob, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return service.serialize_job(job)


@router.post("/jobs/{job_id}/approve")
def api_job_approve(job_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    job = db.get(AVDSJob, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return service.serialize_job(service.approve_job(db, job, actor))


@router.post("/jobs/{job_id}/reject")
def api_job_reject(job_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    job = db.get(AVDSJob, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return service.serialize_job(service.reject_job(db, job, actor))


@router.post("/jobs/{job_id}/cancel")
def api_job_cancel(job_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    job = db.get(AVDSJob, job_id)
    if job is None:
        raise HTTPException(404, "job not found")
    return service.serialize_job(service.cancel_job(db, job, actor))


@router.get("/releases")
def api_releases(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    rows = db.query(AVDSRelease).order_by(AVDSRelease.created_at.desc()).all()
    return [service.serialize_release(r) for r in rows]


@router.post("/releases", status_code=201)
def api_release_create(body: ReleaseIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    row = service.create_release(db, actor, version=body.version, os_name=body.os,
                                 arch=body.arch, notes=body.notes,
                                 artifact_b64=body.artifact_base64,
                                 compatible_from=body.compatible_from,
                                 compatible_to=body.compatible_to)
    return service.serialize_release(row)


@router.get("/releases/{release_id}")
def api_release_detail(release_id: str, request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    row = db.get(AVDSRelease, release_id)
    if row is None:
        raise HTTPException(404, "release not found")
    return service.serialize_release(row)


@router.get("/rollouts")
def api_rollouts(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    rows = db.query(AVDSRollout).order_by(AVDSRollout.created_at.desc()).all()
    return [service.serialize_rollout(db, r) for r in rows]


@router.post("/rollouts", status_code=201)
def api_rollout_create(body: RolloutIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    return service.create_rollout(db, actor, name=body.name, release_id=body.release_id,
                                  mode=body.mode, agent_ids=body.agent_ids,
                                  group_name=body.group_name, canary_count=body.canary_count)


@router.get("/rollouts/{rollout_id}")
def api_rollout_detail(rollout_id: str, request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    ro = db.get(AVDSRollout, rollout_id)
    if ro is None:
        raise HTTPException(404, "rollout not found")
    return service.serialize_rollout(db, ro)


@router.post("/rollouts/{rollout_id}/pause")
def api_rollout_pause(rollout_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    ro = db.get(AVDSRollout, rollout_id)
    if ro is None:
        raise HTTPException(404, "rollout not found")
    return service.pause_rollout(db, ro, actor)


@router.post("/rollouts/{rollout_id}/resume")
def api_rollout_resume(rollout_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    ro = db.get(AVDSRollout, rollout_id)
    if ro is None:
        raise HTTPException(404, "rollout not found")
    return service.resume_rollout(db, ro, actor)


@router.post("/rollouts/{rollout_id}/cancel")
def api_rollout_cancel(rollout_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    ro = db.get(AVDSRollout, rollout_id)
    if ro is None:
        raise HTTPException(404, "rollout not found")
    return service.cancel_rollout(db, ro, actor)


@router.post("/rollouts/{rollout_id}/promote")
def api_rollout_promote(rollout_id: str, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    ro = db.get(AVDSRollout, rollout_id)
    if ro is None:
        raise HTTPException(404, "rollout not found")
    return service.promote_rollout(db, ro, actor)


@router.get("/updates")
def api_updates(request: Request, agent_id: str = "", limit: int = 100,
                db: Session = Depends(get_db)):
    _actor(request, "viewer")
    q = db.query(AVDSUpdateHistory)
    if agent_id:
        q = q.filter(AVDSUpdateHistory.agent_id == agent_id)
    rows = q.order_by(AVDSUpdateHistory.id.desc()).limit(max(1, min(500, limit))).all()
    return [service.serialize_update(r) for r in rows]


@router.get("/telemetry")
def api_telemetry(request: Request, agent_id: str = "", level: str = "", limit: int = 200,
                  db: Session = Depends(get_db)):
    _actor(request, "viewer")
    q = db.query(AVDSTelemetry)
    if agent_id:
        q = q.filter(AVDSTelemetry.agent_id == agent_id)
    if level:
        q = q.filter(AVDSTelemetry.level == level)
    rows = q.order_by(AVDSTelemetry.id.desc()).limit(max(1, min(1000, limit))).all()
    return [service.serialize_telemetry(r) for r in reversed(rows)]


# ---------------------------------------------------------------------------
# Agent-facing protocol (outbound-first, authenticated per request)
# ---------------------------------------------------------------------------


async def _agent_ctx(request: Request, db: Session = Depends(get_db)):
    body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}
    agent = service.authenticate_agent(db, request.method, request.url.path, body, headers)
    return agent, body


@router.get("/agent/time")
def agent_time():
    """Unauthenticated clock reference so agents can recover from local clock drift."""
    return {"server_time": time.time()}


@router.post("/agent/enroll")
async def agent_enroll(request: Request, db: Session = Depends(get_db)):
    body = _parse_json(await request.body())
    return service.enroll_agent(db, body)


@router.post("/agent/heartbeat")
def agent_heartbeat(ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    agent, raw = ctx
    return service.handle_heartbeat(db, agent, _parse_json(raw))


@router.get("/agent/policy")
def agent_policy(ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    agent, _raw = ctx
    return service.get_agent_policy(db, agent)


@router.post("/agent/jobs/poll")
def agent_poll(ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    agent, raw = ctx
    body = _parse_json(raw)
    jobs = service.poll_jobs_for_agent(db, agent, body.get("max_jobs", 5))
    return {"jobs": jobs, "server_time": time.time()}


@router.post("/agent/jobs/{job_id}/result")
def agent_job_result(job_id: str, ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    agent, raw = ctx
    return service.record_job_result(db, agent, job_id, _parse_json(raw))


@router.post("/agent/telemetry")
def agent_telemetry(ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    agent, raw = ctx
    return service.record_agent_telemetry(db, agent, _parse_json(raw))


@router.post("/agent/credentials/rotate")
def agent_rotate(ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    agent, raw = ctx
    body = _parse_json(raw)
    return service.rotate_agent_key(db, agent, str(body.get("public_key") or ""))


@router.get("/agent/releases/{release_id}/manifest")
def agent_release_manifest(release_id: str, ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    row = db.get(AVDSRelease, release_id)
    if row is None:
        raise HTTPException(404, "release not found")
    return service.release_manifest(row)


@router.get("/agent/releases/{release_id}/artifact")
def agent_release_artifact(release_id: str, ctx=Depends(_agent_ctx), db: Session = Depends(get_db)):
    row = db.get(AVDSRelease, release_id)
    if row is None:
        raise HTTPException(404, "release not found")
    return Response(content=service.release_artifact_bytes(row),
                    media_type="application/octet-stream",
                    headers={"X-AVDS-Release-Sha256": row.sha256,
                             "X-AVDS-Release-Version": row.version})
