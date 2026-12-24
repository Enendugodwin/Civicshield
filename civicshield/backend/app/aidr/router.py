"""AiDR API routes (SIEM events, incidents/AI triage, XDR actions, YARA, host firewall)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import governance
from app.aidr import service
from app.aidr.models import AiDRReview, ResponseAction, SecurityEvent, YaraRule
from app.database import get_db
from app.models.models import Incident, IncidentEvent
from app.security import require_role, role_of

router = APIRouter(prefix="/api/aidr", tags=["aidr"])


def _actor(request: Request, minimum: str = "viewer") -> str:
    auth = request.headers.get("authorization")
    x_role = request.headers.get("x-role")
    role = role_of(auth, x_role)
    require_role(minimum, role)
    return governance.actor_of(auth, x_role, request.headers.get("x-user"))


class EventIngestIn(BaseModel):
    events: List[Dict[str, Any]] = Field(default_factory=list)
    asset_id: str = ""
    agent_id: str = ""


class CollectIn(BaseModel):
    agent_id: str = ""
    asset_id: str = ""
    limit: int = Field(default=150, ge=1, le=300)


class TriageIn(BaseModel):
    limit: int = Field(default=5, ge=1, le=20)


class ActionIn(BaseModel):
    action_type: str
    target: str
    agent_id: str = ""
    asset_id: str = ""
    incident_id: int = 0
    event_id: int = 0
    params: Dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=500)
    auto_approve: bool = False


class RevertIn(BaseModel):
    auto_approve: bool = False


class SettingsIn(BaseModel):
    mode: Optional[str] = None
    auto_review: Optional[bool] = None
    auto_response: Optional[str] = None
    custom_actions: Optional[List[str]] = None
    custom_min_severity: Optional[str] = None
    collect_interval_seconds: Optional[int] = None
    yara_scan_interval_seconds: Optional[int] = None
    retention_days: Optional[int] = None


class YaraIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    source: str = Field(min_length=1, max_length=20000)
    description: str = Field(default="", max_length=1000)
    severity: str = "medium"
    tags: List[str] = Field(default_factory=list)
    enabled: bool = True


class YaraUpdateIn(BaseModel):
    name: Optional[str] = None
    source: Optional[str] = Field(default=None, max_length=20000)
    description: Optional[str] = None
    severity: Optional[str] = None
    tags: Optional[List[str]] = None
    enabled: Optional[bool] = None


class YaraValidateIn(BaseModel):
    source: str = Field(min_length=1, max_length=20000)


class YaraTestIn(BaseModel):
    source: str = Field(min_length=1, max_length=20000)
    sample: str = Field(default="", max_length=20000)


class YaraScanIn(BaseModel):
    agent_id: str = ""
    asset_id: str = ""
    rule_ids: Optional[List[int]] = None
    paths: Optional[List[str]] = None
    max_files: int = Field(default=1000, ge=1, le=5000)
    max_bytes: int = Field(default=2000000, ge=1024, le=10485760)


class FirewallRefreshIn(BaseModel):
    agent_id: str


class FirewallRuleIn(BaseModel):
    agent_id: str = ""
    asset_id: str = ""
    name: str = Field(min_length=2, max_length=61)
    action: str = "block"
    direction: str = "inbound"
    protocol: str = "any"
    port: str = ""
    remote: str = "any"
    reason: str = Field(default="", max_length=500)


class FirewallRemoveIn(BaseModel):
    agent_id: str = ""
    asset_id: str = ""
    name: str = Field(min_length=2, max_length=61)
    reason: str = Field(default="", max_length=500)


# ------------------------------------------------------------------ overview
@router.get("/overview")
def api_overview(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    return service.overview(db)


@router.get("/readiness")
def api_readiness(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    from app.aidr import readiness
    return readiness.compute(db)


@router.get("/detections")
def api_detections(request: Request):
    _actor(request, "viewer")
    return {"correlation": service.detections_catalog()}


# -------------------------------------------------------------------- events
@router.get("/events")
def api_events(request: Request, q: str = "", severity: str = "", category: str = "",
               source: str = "", asset_id: str = "", agent_id: str = "",
               incident_id: str = "", hours: str = "", limit: int = 100, offset: int = 0,
               db: Session = Depends(get_db)):
    _actor(request, "viewer")
    return service.list_events(db, q=q, severity=severity, category=category, source=source,
                               asset_id=asset_id, agent_id=agent_id, incident_id=incident_id,
                               hours=hours, limit=limit, offset=offset)


@router.get("/events/{event_id}")
def api_event_detail(event_id: int, request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    ev = db.get(SecurityEvent, event_id)
    if ev is None:
        raise HTTPException(404, "event not found")
    return service.serialize_event(ev, full=True)


@router.post("/events/ingest", status_code=201)
def api_events_ingest(body: EventIngestIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    if len(body.events) > 300:
        raise HTTPException(422, "at most 300 events per ingest request")
    res = service.ingest_events(db, body.events, asset_id=body.asset_id,
                                agent_id=body.agent_id, actor=actor)
    return res


@router.post("/collect", status_code=201)
def api_collect(body: CollectIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    return service.collect_now(db, actor, agent_id=body.agent_id, asset_id=body.asset_id,
                               limit=body.limit)


@router.post("/triage")
def api_triage(body: TriageIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    return service.triage_pending(db, actor=actor, limit=body.limit)


# ----------------------------------------------------- incident AI review
@router.post("/incidents/{iid}/review")
def api_incident_review(iid: int, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    inc = db.get(Incident, iid)
    if inc is None:
        raise HTTPException(404, "incident not found")
    return service.review_incident(db, iid, actor=actor, trigger="manual")


# ------------------------------------------------------------------- actions
@router.get("/actions")
def api_actions(request: Request, status: str = "", incident_id: str = "",
                limit: int = 200, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    return service.list_actions(db, status=status, incident_id=incident_id, limit=limit)


def _action_payload(db: Session, row: ResponseAction) -> Dict[str, Any]:
    from app.avds.models import AVDSJob
    job = db.get(AVDSJob, row.job_id) if row.job_id else None
    return service.serialize_action(row, job)


@router.post("/actions", status_code=201)
def api_action_create(body: ActionIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    row = service.create_response_action(
        db, actor, action_type=body.action_type, target=body.target,
        agent_id=body.agent_id, asset_id=body.asset_id, incident_id=body.incident_id,
        event_id=body.event_id, params=body.params, reason=body.reason,
        mode="manual", auto_approve=body.auto_approve)
    return _action_payload(db, row)


@router.post("/actions/{action_id}/approve")
def api_action_approve(action_id: int, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    row = service.approve_response_action(db, actor, action_id)
    return _action_payload(db, row)


@router.post("/actions/{action_id}/reject")
def api_action_reject(action_id: int, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    row = service.reject_response_action(db, actor, action_id)
    return _action_payload(db, row)


@router.post("/actions/{action_id}/revert")
def api_action_revert(action_id: int, body: RevertIn, request: Request,
                      db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    row = service.revert_response_action(db, actor, action_id, auto_approve=body.auto_approve)
    return _action_payload(db, row)


# ------------------------------------------------------------------ settings
@router.get("/settings")
def api_settings(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    return service.get_settings(db)


@router.patch("/settings")
def api_settings_update(body: SettingsIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    return service.update_settings(db, actor, body.model_dump(exclude_none=True))


# ---------------------------------------------------------------------- YARA
@router.get("/yara")
def api_yara_list(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    rows = db.query(YaraRule).order_by(YaraRule.builtin.desc(), YaraRule.name.asc()).all()
    return {"rules": [service.serialize_yara(r) for r in rows]}


@router.post("/yara", status_code=201)
def api_yara_create(body: YaraIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    row = service.create_yara_rule(db, actor, name=body.name, source=body.source,
                                   description=body.description, severity=body.severity,
                                   tags=body.tags, enabled=body.enabled)
    return service.serialize_yara(row)


@router.post("/yara/validate")
def api_yara_validate(body: YaraValidateIn, request: Request):
    _actor(request, "viewer")
    ok, names, errors = service.validate_yara_source(body.source)
    return {"ok": ok, "rules": names, "errors": errors}


@router.post("/yara/test")
def api_yara_test(body: YaraTestIn, request: Request):
    _actor(request, "viewer")
    return service.test_yara_rule(body.source, body.sample)


@router.patch("/yara/{rule_id}")
def api_yara_update(rule_id: int, body: YaraUpdateIn, request: Request,
                    db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    row = service.update_yara_rule(db, actor, rule_id, **body.model_dump(exclude_none=True))
    return service.serialize_yara(row)


@router.delete("/yara/{rule_id}")
def api_yara_delete(rule_id: int, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "admin")
    service.delete_yara_rule(db, actor, rule_id)
    return {"deleted": True, "id": rule_id}


@router.post("/yara/scan", status_code=201)
def api_yara_scan(body: YaraScanIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    return service.scan_yara(db, actor, agent_id=body.agent_id, asset_id=body.asset_id,
                             rule_ids=body.rule_ids, paths=body.paths,
                             max_files=body.max_files, max_bytes=body.max_bytes)


# ------------------------------------------------------------------ firewall
@router.get("/firewall")
def api_firewall(request: Request, db: Session = Depends(get_db)):
    _actor(request, "viewer")
    return service.firewall_overview(db)


@router.post("/firewall/refresh", status_code=201)
def api_firewall_refresh(body: FirewallRefreshIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    return service.refresh_firewall(db, actor, body.agent_id)


@router.post("/firewall/rules", status_code=201)
def api_firewall_rule_add(body: FirewallRuleIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    action = str(body.action or "block").lower()
    if action not in ("allow", "block"):
        raise HTTPException(422, "action must be allow or block")
    row = service.create_response_action(
        db, actor, action_type="firewall_allow" if action == "allow" else "firewall_block",
        target=body.name, agent_id=body.agent_id, asset_id=body.asset_id,
        params={"direction": body.direction, "protocol": body.protocol,
                "port": body.port, "remote": body.remote},
        reason=body.reason or f"Host firewall {action} rule",
        mode="manual", auto_approve=False)
    return _action_payload(db, row)


@router.post("/firewall/rules/remove", status_code=201)
def api_firewall_rule_remove(body: FirewallRemoveIn, request: Request, db: Session = Depends(get_db)):
    actor = _actor(request, "operator")
    row = service.create_response_action(
        db, actor, action_type="firewall_remove", target=body.name,
        agent_id=body.agent_id, asset_id=body.asset_id,
        reason=body.reason or "Remove managed host firewall rule",
        mode="manual", auto_approve=False)
    return _action_payload(db, row)

