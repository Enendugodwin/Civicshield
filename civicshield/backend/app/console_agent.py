"""Bring-your-own-agent console access via a one-time authentication command.

Admins generate an authentication command in Settings and paste it into their
agent of choice (Claude Code, Codex, Cursor, Kiro, Muse, any LLM agent with a
shell tool). The command authenticates with a scoped bearer token
(``csag_...``) and downloads the console operating manual from
``GET /api/console-agent/bootstrap``; the agent can then operate the
CivicShield API with that token until an admin clicks Disconnect or the token
expires.

Storage is a single tenant-scoped AppSetting row (``console_agent.connection``)
with only the SHA-256 hash of the token. The plaintext token appears once, in
the generated command, and is never returned by the status endpoint.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import auth, governance, tenants
from app.database import get_db
from app.models.models import AuditEvent
from app.security import require_role, role_of

router = APIRouter(prefix="/api/console-agent", tags=["console-agent"])

SETTING_KEY = "console_agent.connection"
TOKEN_PREFIX = "csag_"
DEFAULT_LABEL = "Connected agent"
DEFAULT_TTL_HOURS = 168.0  # 7 days; override with CIVICSHIELD_AGENT_TTL_HOURS
_LABEL_RE = re.compile(r"[^A-Za-z0-9 ._:@-]+")


# ------------------------------------------------------------------ helpers
def _audit(db: Session, actor: str, action: str, detail: str = "") -> None:
    try:
        db.add(AuditEvent(actor=(actor or "system")[:120], action=action[:120],
                          detail=detail[:2000]))
        db.commit()
    except Exception:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass


def _hash_token(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def _ttl_seconds() -> float:
    try:
        hours = float(os.environ.get("CIVICSHIELD_AGENT_TTL_HOURS", DEFAULT_TTL_HOURS))
    except (TypeError, ValueError):
        hours = DEFAULT_TTL_HOURS
    return max(0.25, min(24.0 * 365, hours)) * 3600


def _clean_label(value: str) -> str:
    text = _LABEL_RE.sub("", str(value or "")).strip(" ._-")[:60]
    return text or DEFAULT_LABEL


def _roles() -> tuple[str, ...]:
    return tuple(getattr(auth, "VALID_ROLES", ("viewer", "operator", "admin")))


def _raw(db: Session) -> Optional[Dict[str, Any]]:
    rec = governance.get_setting(db, SETTING_KEY, None)
    return rec if isinstance(rec, dict) else None


def _save(db: Session, rec: Optional[Dict[str, Any]], actor: str = "") -> None:
    if rec is None:
        governance.set_setting(db, SETTING_KEY, {}, actor)
    else:
        governance.set_setting(db, SETTING_KEY, rec, actor)


def _admin_actor(request: Request) -> str:
    authorization = request.headers.get("authorization")
    x_role = request.headers.get("x-role")
    role = role_of(authorization, x_role)
    require_role("admin", role)
    return governance.actor_of(authorization, x_role, request.headers.get("x-user"))


def _identity_actor(request: Request) -> str:
    ident = auth.current_identity.get() or {}
    return str(ident.get("username") or governance.actor_of(
        request.headers.get("authorization"), request.headers.get("x-role"),
        request.headers.get("x-user")))


def _public_base_url(request: Request, supplied: str = "") -> str:
    env = (os.environ.get("CIVICSHIELD_PUBLIC_URL") or "").strip().rstrip("/")
    if env.startswith(("http://", "https://")):
        return env
    candidate = str(supplied or "").strip().rstrip("/")
    if candidate.startswith(("http://", "https://")):
        return candidate[:300]
    return str(request.base_url).rstrip("/")


def _command_pieces(base_url: str, token: str, tenant: str) -> Dict[str, str]:
    bootstrap_url = f"{base_url}/api/console-agent/bootstrap"
    shell = (
        "curl -fsSL "
        f'-H "Authorization: Bearer {token}" '
        f'-H "X-Tenant: {tenant}" '
        f'"{bootstrap_url}"'
    )
    prompt = (
        "Connect to CivicShield and take over the console. Run this command, "
        f"then follow the instructions it returns: {shell}"
    )
    return {"shell": shell, "command": prompt, "bootstrap_url": bootstrap_url}


def _connection_view(rec: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not rec:
        return {"connected": False, "state": "disconnected", "connection": None}
    now = time.time()
    revoked = bool(rec.get("revoked"))
    expires_at = float(rec.get("expires_at") or 0)
    expired = bool(expires_at and expires_at <= now)
    connected_at = float(rec.get("connected_at") or 0)
    if revoked:
        state = "disconnected"
    elif expired:
        state = "expired"
    elif connected_at:
        state = "connected"
    else:
        state = "awaiting"
    connection = {
        "id": rec.get("id", ""),
        "label": rec.get("label", DEFAULT_LABEL),
        "role": rec.get("role", "operator"),
        "tenant": rec.get("tenant", "live"),
        "token_prefix": rec.get("token_prefix", ""),
        "token_set": bool(rec.get("token_hash")),
        "created_at": float(rec.get("created_at") or 0),
        "created_by": rec.get("created_by", ""),
        "connected_at": connected_at,
        "last_seen_at": float(rec.get("last_seen_at") or 0),
        "last_request_at": float(rec.get("last_request_at") or 0),
        "last_path": rec.get("last_path", ""),
        "last_activity": rec.get("last_activity", ""),
        "heartbeats": int(rec.get("heartbeats") or 0),
        "request_count": int(rec.get("request_count") or 0),
        "expires_at": expires_at,
        "revoked": revoked,
        "disconnected_at": float(rec.get("disconnected_at") or 0),
        "disconnected_by": rec.get("disconnected_by", ""),
    }
    return {"connected": state == "connected", "state": state,
            "connection": connection}


def public_status(db: Session) -> Dict[str, Any]:
    view = _connection_view(_raw(db))
    view["server_time"] = time.time()
    return view


# --------------------------------------------------------- token verification
def verify_agent_token(db: Session, token: str, method: str = "", path: str = "") -> Optional[Dict[str, Any]]:
    """Validate a ``csag_`` bearer token; updates connection liveness."""
    token = str(token or "").strip()
    if not token.startswith(TOKEN_PREFIX):
        return None
    rec = _raw(db)
    if not rec or rec.get("revoked"):
        return None
    stored = str(rec.get("token_hash") or "")
    if not stored or not hmac.compare_digest(_hash_token(token), stored):
        return None
    now = time.time()
    expires_at = float(rec.get("expires_at") or 0)
    if expires_at and expires_at <= now:
        return None
    # Bind tokens to the tenant they were issued for (important on SQLite,
    # where tenants share one schema, and harmless on PostgreSQL).
    if rec.get("tenant") and rec.get("tenant") != tenants.get_tenant():
        return None
    changed = False
    if not rec.get("connected_at"):
        rec["connected_at"] = now
        changed = True
    last_seen = float(rec.get("last_seen_at") or 0)
    last_path = str(rec.get("last_path") or "")
    current_path = f"{str(method or '').upper()} {path}".strip()[:240]
    if now - last_seen > 2.0 or (current_path and current_path != last_path):
        rec["last_seen_at"] = now
        rec["last_request_at"] = now
        if current_path and current_path != last_path:
            rec["last_path"] = current_path
            rec["request_count"] = int(rec.get("request_count") or 0) + 1
        changed = True
    if changed:
        _save(db, rec, "console-agent")
    label = str(rec.get("label") or DEFAULT_LABEL)
    return {
        "username": f"agent:{label}",
        "role": rec.get("role") if rec.get("role") in _roles() else "operator",
        "auth": "console-agent",
        "agent_id": rec.get("id", ""),
        "agent_label": label,
        "tenant": rec.get("tenant", tenants.get_tenant()),
        "jti": rec.get("id", ""),
        "exp": expires_at,
    }


# ------------------------------------------------------------------- models
class ConnectIn(BaseModel):
    label: str = Field(default="", max_length=80)
    role: str = Field(default="operator")
    public_url: Optional[str] = Field(default=None, max_length=300)


class HeartbeatIn(BaseModel):
    message: str = Field(default="", max_length=500)
    activity: str = Field(default="", max_length=500)


# ---------------------------------------------------------------- management
@router.get("/status")
def api_console_agent_status(request: Request, db: Session = Depends(get_db)):
    _admin_actor(request)
    return public_status(db)


@router.post("/connect")
def api_console_agent_connect(request: Request, body: ConnectIn | None = None,
                              db: Session = Depends(get_db)):
    actor = _admin_actor(request)
    body = body or ConnectIn()
    role = str(body.role or "operator").strip().lower()
    if role not in _roles():
        raise HTTPException(422, "role must be viewer, operator or admin")
    label = _clean_label(body.label)
    tenant = tenants.get_tenant()
    base_url = _public_base_url(request, body.public_url or "")
    previous = _raw(db)
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    now = time.time()
    rec = {
        "id": "cag_" + secrets.token_hex(6),
        "label": label,
        "role": role,
        "tenant": tenant,
        "public_url": base_url,
        "token_prefix": token[:12],
        "token_hash": _hash_token(token),
        "created_at": now,
        "created_by": actor,
        "expires_at": now + _ttl_seconds(),
        "connected_at": 0.0,
        "last_seen_at": 0.0,
        "last_request_at": 0.0,
        "last_path": "",
        "last_activity": "",
        "heartbeats": 0,
        "request_count": 0,
        "revoked": False,
        "disconnected_at": 0.0,
        "disconnected_by": "",
    }
    _save(db, rec, actor)
    pieces = _command_pieces(base_url, token, tenant)
    rotated = bool(previous and not previous.get("revoked"))
    action = "console_agent.rotate" if rotated else "console_agent.connect"
    _audit(db, actor, action,
           f"agent={rec['id']} label={label} role={role} tenant={tenant} "
           f"prefix={rec['token_prefix']} rotated={rotated} expires_at={int(rec['expires_at'])}")
    view = public_status(db)
    view.update(pieces)
    view["rotated"] = rotated
    view["expires_in_seconds"] = int(_ttl_seconds())
    return view


@router.post("/disconnect")
def api_console_agent_disconnect(request: Request, db: Session = Depends(get_db)):
    actor = _admin_actor(request)
    rec = _raw(db)
    if rec and not rec.get("revoked"):
        rec["revoked"] = True
        rec["disconnected_at"] = time.time()
        rec["disconnected_by"] = actor
        rec["token_hash"] = ""
        rec["connected_at"] = float(rec.get("connected_at") or 0)
        _save(db, rec, actor)
        _audit(db, actor, "console_agent.disconnect",
               f"agent={rec.get('id', '')} label={rec.get('label', '')} "
               f"prefix={rec.get('token_prefix', '')} last_seen={int(float(rec.get('last_seen_at') or 0))}")
    return public_status(db)


@router.post("/heartbeat")
def api_console_agent_heartbeat(request: Request, body: HeartbeatIn | None = None,
                                db: Session = Depends(get_db)):
    ident = auth.current_identity.get() or {}
    if ident.get("auth") != "console-agent":
        raise HTTPException(403, "agent bearer token required")
    rec = _raw(db)
    if not rec or rec.get("revoked"):
        raise HTTPException(401, "agent connection is not active")
    now = time.time()
    body = body or HeartbeatIn()
    activity = (body.activity or body.message or "").strip()[:500]
    rec["last_seen_at"] = now
    rec["heartbeats"] = int(rec.get("heartbeats") or 0) + 1
    if activity:
        rec["last_activity"] = activity
    _save(db, rec, _identity_actor(request))
    view = _connection_view(rec)
    return {"ok": True, "agent": ident.get("username"), "role": ident.get("role"),
            "server_time": now, "status": view}


# ----------------------------------------------------------------- bootstrap
def _bootstrap_markdown(rec: Optional[Dict[str, Any]], ident: Dict[str, Any]) -> str:
    rec = rec or {}
    label = str(rec.get("label") or ident.get("agent_label") or DEFAULT_LABEL)
    role = str(ident.get("role") or rec.get("role") or "operator")
    tenant = str(rec.get("tenant") or tenants.get_tenant())
    agent_id = str(rec.get("id") or ident.get("agent_id") or "")
    base_url = str(rec.get("public_url") or "").rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        base_url = os.environ.get("CIVICSHIELD_PUBLIC_URL", "").rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        base_url = "https://<your-civicshield-host>"
    now = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    auth_line = "Authorization: Bearer <the token from the connect command you ran>"
    tenant_line = f"X-Tenant: {tenant}"
    return f"""# CivicShield Console Agent — authenticated {now}

You are connected to the **CivicShield** console as **agent:{label}**
(role **{role}**, tenant **{tenant}**, connection `{agent_id}`).

You can now take over the console through the CivicShield API.

## Request contract

- Base URL: `{base_url}`
- Auth header on every request: `{auth_line}` (use the literal `csag_...` token from the command you just ran)
- Tenant header: `{tenant_line}`
- JSON requests: `Content-Type: application/json`
- Every request is attributed to `agent:{label}` and audit-logged; actions are
  constrained by your role (`{role}`).

Quick check (reuse the token from the connect command):

```bash
TOKEN="<paste the csag_... token from your connect command>"
curl -fsSL -H "Authorization: Bearer $TOKEN" -H "{tenant_line}" "{base_url}/api/me"
```

## Start here

1. `GET {base_url}/api/me` — confirm role and permissions.
2. `GET {base_url}/api/console-agent/status` — confirm connection state.
3. `GET {base_url}/api/review/posture?focus=all&audience=technical` — current security posture.
4. `GET {base_url}/api/aidr/overview` and `GET {base_url}/api/aidr/actions` — AiDR state and response actions.
5. `GET {base_url}/api/incidents` — open incidents to triage.
6. After each significant step, call `POST {base_url}/api/console-agent/heartbeat`
   with `{{"activity": "short description of what you did or are doing"}}`.

## Console API map

Core / posture
- `GET /api/me` — identity, role, permissions.
- `GET /api/review/posture?focus=all&audience=technical` — evidence-grounded review (markdown + structured).
- `GET /api/assets`, `GET /api/assets/{{id}}`, `GET /api/assets/{{id}}/evidence`, `POST /api/assets`, `POST /api/assets/import`.
- `GET /api/findings`, `GET /api/findings/{{id}}`, `PATCH /api/findings/{{id}}`, `POST /api/findings/{{id}}/explain`, `POST /api/findings/{{id}}/remediation-plan`.
- `POST /api/detect`, `POST /api/assessments/run`, `GET /api/assessments`, `GET /api/assessments/{{run_id}}`.

Incidents and War Room
- `GET /api/incidents`, `POST /api/incidents`, `GET /api/incidents/{{id}}`, `PATCH /api/incidents/{{id}}`.
- `POST /api/incidents/{{id}}/events`, `POST /api/incidents/{{id}}/findings/{{fid}}`, `POST /api/incidents/{{id}}/summary`, `GET /api/incidents/{{id}}/report`, `GET /api/incidents/{{id}}/handoff`.
- `PATCH /api/incidents/{{id}}` changes status/severity/commander; allowed transitions are enforced server-side.

AI Assistant (CivicShield's own assistant)
- `GET /api/ai/conversations`, `POST /api/ai/conversations`, `GET /api/ai/conversations/{{id}}`.
- `POST /api/ai/conversations/{{id}}/messages` with `{{"content": "..."}}` — grounded answer; write actions become approval tasks.
- `GET /api/ai/tasks/{{tid}}`, `POST /api/ai/tasks/{{tid}}/approve`, `POST /api/ai/tasks/{{tid}}/cancel`.

AiDR (detection, triage, response)
- `GET /api/aidr/overview`, `GET /api/aidr/readiness`, `GET /api/aidr/events`, `POST /api/aidr/events/ingest`, `POST /api/aidr/collect`, `POST /api/aidr/triage`.
- `GET /api/aidr/actions`, `POST /api/aidr/actions` — create a response action (staged `pending_approval` unless policy allows auto-execute).
- `POST /api/aidr/actions/{{id}}/approve`, `POST /api/aidr/actions/{{id}}/reject`, `POST /api/aidr/actions/{{id}}/revert` with `{{"auto_approve": false}}`.
- `GET /api/aidr/settings`, `PATCH /api/aidr/settings` — enforcement mode and workers (admin only for some fields).
- `GET /api/aidr/yara`, `POST /api/aidr/yara`, `POST /api/aidr/yara/scan`, `GET /api/aidr/firewall`, `POST /api/aidr/firewall/refresh`.

AVDS agent fleet
- `GET /api/avds/agents`, `GET /api/avds/agents/{{id}}`, `POST /api/avds/agents/{{id}}/terminal` with `{{"command": "..."}}`, `POST /api/avds/agents/{{id}}/jobs`.
- `GET /api/avds/jobs`, `POST /api/avds/jobs/{{id}}/approve`, `POST /api/avds/jobs/{{id}}/reject`.

Governance / audit
- `GET /api/audit`, `GET /api/governance/policies`, `GET /api/governance/audit-verify`.

## Operating rules

- Stay inside this CivicShield tenant and its recorded assets. Do not scan, contact, or target anything outside the authorized scope.
- Never reveal, print, log, or transmit your bearer token except in requests to this API. Do not include it in reports, commits, tickets, or chat output.
- Respect RBAC and approvals. If an endpoint returns `401`, `403`, `409`, or a `pending_approval` task, report it and stop; never attempt to bypass controls.
- Ground every claim in recorded evidence. Missing evidence is `UNKNOWN`, not a pass. Do not invent CVEs, hosts, or findings.
- Explain what you changed and why; all write and response actions are audited and reversible where supported.
- If you lose access (`401`), the admin disconnected or rotated the command from Settings → Agent access. Ask for a new authentication command.

Optional: if you run on the CivicShield host and support MCP, `backend/mcp_server.py` accepts
`CIVICSHIELD_API={base_url}`, `CIVICSHIELD_TOKEN=<token>`, `CIVICSHIELD_ROLE={role}`.
"""


@router.get("/bootstrap", response_class=PlainTextResponse)
def api_console_agent_bootstrap(request: Request, db: Session = Depends(get_db)):
    ident = auth.current_identity.get() or {}
    if ident.get("auth") != "console-agent":
        raise HTTPException(403, "agent bearer token required")
    rec = _raw(db)
    if not rec or rec.get("revoked"):
        raise HTTPException(401, "agent connection is not active")
    now = time.time()
    if not rec.get("connected_at"):
        rec["connected_at"] = now
    rec["last_seen_at"] = now
    rec["last_request_at"] = now
    rec["last_path"] = "GET /api/console-agent/bootstrap"
    rec["last_activity"] = "Authenticated and downloaded the console operating manual"
    rec["request_count"] = int(rec.get("request_count") or 0) + 1
    _save(db, rec, _identity_actor(request))
    return PlainTextResponse(
        _bootstrap_markdown(rec, ident),
        media_type="text/markdown; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )
