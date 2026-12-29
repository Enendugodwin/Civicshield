"""CivicShield full backend API (SQLite default)."""
from __future__ import annotations

import csv
import io
import json
import os
import re
import time
import threading
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response, FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import Base, SessionLocal, engine, get_db
from app.models.models import (
    AITask,
    ArchImportBatch,
    ArchProposal,
    AssessmentResult,
    AssessmentRun,
    Asset,
    AssetRelationship,
    AuditEvent,
    BackupRecord,
    ChatMessage,
    Conversation,
    Finding,
    Incident,
    IncidentEvent,
    RiskAssessment,
    Service,
    ThreatIndicator,
)
from app.schemas.schemas import AssetOut, RelationshipOut, ServiceOut
from app.avds import models as _avds_models  # noqa: F401  (create AVDS tables)
from app.aidr import models as _aidr_models  # noqa: F401  (create AiDR tables)
from app.aidr import service as aidr_service
from app.aidr.router import router as aidr_router
from app import detection, governance, protector, review, vuln_intel
from app.detection_rules import router as detection_rules_router
from app.governance_router import router as governance_router
from app.protector_router import router as protector_router
from app.notifications import router as notifications_router
from app.syslog_service import router as syslog_router
from app.console_agent import router as console_agent_router

# Hoisted engine imports (Optimization: previously re-resolved per request,
# growing sys.path unboundedly on every assessment/recovery call).
import sys as _sys
from pathlib import Path as _Path

_HERE = _Path(__file__).resolve()
for _p in (_HERE.parents[2], _HERE.parents[1]):
    if str(_p) not in _sys.path:
        _sys.path.insert(0, str(_p))
import baseline_guard  # noqa: E402
import impact_engine  # noqa: E402
import recovery as _recovery_sim  # noqa: E402

Base.metadata.create_all(bind=engine)

# Lightweight additive migration for existing demo DBs (no-op when current).
def _ensure_columns():
    if engine.dialect.name != "sqlite":
        try:
            from sqlalchemy import text as _text
            with engine.begin() as conn:
                conn.execute(_text("ALTER TABLE assets ADD COLUMN IF NOT EXISTS ip_address TEXT DEFAULT ''"))
                conn.execute(_text("ALTER TABLE assets ADD COLUMN IF NOT EXISTS mac_address TEXT DEFAULT ''"))
        except Exception:
            pass
        return
    import sqlite3
    with sqlite3.connect(engine.url.database or "./civicshield.db") as conn:
        acols = {r[1] for r in conn.execute("PRAGMA table_info(assets)").fetchall()}
        for name, ddl in (("ip_address", "TEXT DEFAULT ''"), ("mac_address", "TEXT DEFAULT ''")):
            if acols and name not in acols:
                conn.execute(f"ALTER TABLE assets ADD COLUMN {name} {ddl}")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
        for name, ddl in (("workflow", "TEXT DEFAULT 'open'"), ("assignee", "TEXT DEFAULT ''"),
                          ("resolution_reason", "TEXT DEFAULT ''")):
            if name not in cols:
                conn.execute(f"ALTER TABLE findings ADD COLUMN {name} {ddl}")
        icols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)").fetchall()}
        for name, ddl in (("severity", "TEXT DEFAULT 'medium'"), ("commander", "TEXT DEFAULT ''")):
            if name not in icols:
                conn.execute(f"ALTER TABLE incidents ADD COLUMN {name} {ddl}")
        rcols = {r[1] for r in conn.execute("PRAGMA table_info(assessment_runs)").fetchall()}
        if rcols and "scope" not in rcols:
            conn.execute("ALTER TABLE assessment_runs ADD COLUMN scope TEXT DEFAULT 'all'")
        relcols = {r[1] for r in conn.execute("PRAGMA table_info(relationships)").fetchall()}
        for name, ddl in (("provenance", "TEXT DEFAULT 'manual'"),
                          ("evidence_ref", "TEXT DEFAULT ''"),
                          ("created_at", "REAL DEFAULT 0"),
                          ("updated_at", "REAL DEFAULT 0")):
            if relcols and name not in relcols:
                conn.execute(f"ALTER TABLE relationships ADD COLUMN {name} {ddl}")
        # Phase 6: audit hash-chain columns on existing demo DBs.
        try:
            acols = {r[1] for r in conn.execute("PRAGMA table_info(audit_events)").fetchall()}
            for name, ddl in (("prev_hash", "TEXT DEFAULT ''"),
                              ("entry_hash", "TEXT DEFAULT ''")):
                if acols and name not in acols:
                    conn.execute(f"ALTER TABLE audit_events ADD COLUMN {name} {ddl}")
        except Exception:
            pass
        conn.commit()

try:
    _ensure_columns()
except Exception:
    pass

try:
    aidr_service.ensure_schema()
except Exception:
    pass

from contextlib import asynccontextmanager


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Startup: versioned migrations, audit chain, WAL, protector threads."""
    try:
        from app import migrations as _mig
        _mig.migrate()
    except Exception:
        pass
    try:
        db = SessionLocal()
        try:
            governance.backfill_audit_chain(db)
        finally:
            db.close()
    except Exception:
        pass
    # The Live Environment never auto-seeds fictional demo data. Only the
    # isolated Demo Environment tenant is seeded (see app.tenants.ensure_demo_tenant).
    try:
        from app import tenants as _tenants
        _tenants.ensure_demo_tenant()
    except Exception:
        pass
    try:
        aidr_service.startup_seed()
    except Exception:
        pass
    try:
        protector.enable_wal()
    except Exception:
        pass
    try:
        from app import auth as _auth
        db = SessionLocal()
        try:
            _auth.bootstrap_admin(db)
        finally:
            db.close()
    except Exception:
        pass
    try:
        protector.ensure_started()
    except Exception:
        pass
    try:
        aidr_service.ensure_started()
    except Exception:
        pass
    try:
        from app import threat_sync as _threat_sync
        _threat_sync.ensure_started()
    except Exception:
        pass
    yield


app = FastAPI(title="CivicShield", lifespan=_lifespan)
_CORS_EXTRA = [o.strip() for o in os.getenv("CIVICSHIELD_CORS_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", *_CORS_EXTRA],
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Role", "X-Tenant"],
)

try:
    from app.fixpilot_router import router as fixpilot_router
    app.include_router(fixpilot_router)
except Exception:
    pass

app.include_router(detection_rules_router)
app.include_router(protector_router)
app.include_router(governance_router)

from app.avds.router import router as avds_router
app.include_router(avds_router)
app.include_router(aidr_router)
app.include_router(notifications_router)
app.include_router(syslog_router)
app.include_router(console_agent_router)

try:
    from app.auth_router import router as auth_router
    app.include_router(auth_router)
except Exception:
    pass


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    """Resolve tenant + signed Bearer sessions and enforce local auth on /api/*."""
    from app import auth as _auth
    from app import tenants as _tenants
    from app.database import SessionLocal
    tenant = _tenants.resolve_tenant(
        request.headers.get("x-tenant") or request.query_params.get("tenant") or "")
    tenant_token = _tenants.set_tenant(tenant)
    token = _auth.bearer_token(request.headers.get("authorization"))
    path = request.url.path
    ident = None
    if token:
        db = SessionLocal()
        try:
            ident = _auth.verify_token(db, token)
            if ident is None and token.startswith("csag_"):
                from app import console_agent as _console_agent
                ident = _console_agent.verify_agent_token(db, token, request.method, path)
        except Exception:
            ident = None
        finally:
            db.close()
    ctx = _auth.current_identity.set(ident)
    try:
        if _auth.auth_mode() == "local" and request.method != "OPTIONS" and path.startswith("/api/"):
            public = (path in ("/api/health", "/api/auth/login", "/api/auth/status", "/api/tenants")
                      or path == "/api/syslog/ingest"
                      or path.startswith("/api/avds/agent/"))
            if not public and ident is None:
                return JSONResponse({"detail": "authentication required"}, status_code=401)
        return await call_next(request)
    finally:
        _auth.current_identity.reset(ctx)
        _tenants.reset_tenant(tenant_token)


@app.get("/api/tenants")
def api_tenants():
    """List available tenants/environments and the active one."""
    from app import tenants as _tenants
    return {"active": _tenants.get_tenant(), "tenants": _tenants.list_tenants()}


def role_of(authorization: str | None = None, x_role: str | None = None) -> str:
    from app.security import role_of as _role_of
    return _role_of(authorization, x_role)


def require_role(minimum: str, role: str):
    from app.security import require_role as _require_role
    _require_role(minimum, role)


@app.get("/api/me")
def api_me(authorization: str | None = Header(default=None),
           x_role: str | None = Header(default=None)):
    """Current account descriptor (authenticated session user or demo role)."""
    role = role_of(authorization, x_role)
    can = {
        "viewer": ["read"],
        "operator": ["read", "assess", "detect", "workflow", "recovery", "remediation"],
        "admin": ["read", "assess", "detect", "workflow", "recovery", "remediation",
                  "retire_assets", "reset_demo", "manage_access"],
    }[role]
    from app import auth as _auth
    ident = _auth.current_identity.get()
    if ident:
        return {"username": ident.get("username"), "role": role, "permissions": can,
                "demo": False, "auth_mode": _auth.auth_mode(),
                "note": "Authenticated session user."}
    return {"username": "Demo Owner", "role": role, "permissions": can,
            "demo": True, "auth_mode": _auth.auth_mode(),
            "note": "Demo role header. Set CIVICSHIELD_AUTH_MODE=local for authenticated accounts."}


def audit(db: Session, actor: str, action: str, detail: str = ""):
    db.add(AuditEvent(actor=actor, action=action, detail=detail[:2000]))
    db.commit()


def _finding_source(rule_id: str) -> str:
    rid = str(rule_id or "").upper()
    if rid.startswith(("CVE-", "UBUNTU-CVE-", "DEBIAN-CVE-", "USN-", "GHSA-", "DSA-")):
        return "vulnerability"
    if rid.startswith("AR-"):
        return "architecture"
    if rid.startswith("DR-"):
        return "custom"
    return "configuration"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/health")
def api_health():
    try:
        from app.ai import ai_service
        ai = ai_service.status()
    except Exception:
        ai = {"mode": "offline-fallback", "model_available": False}
    return {"status": "ok", "ai": {"available": bool(ai.get("model_available")), "mode": ai.get("mode", "offline-fallback")}}

# ---- assets ----
class AssetIn(BaseModel):
    name: str = Field(min_length=1)
    kind: str = "server"
    hostname: str = ""
    ip_address: str = ""
    mac_address: str = ""
    owner: str = ""
    os_name: str = ""
    environment: str = "production"
    zone: str = "central"
    criticality: str = "low"
    criticality_reason: str = ""
    status: str = "operational"
    evidence_json: str = "{}"


@app.get("/api/assets", response_model=list[AssetOut])
def api_assets(db: Session = Depends(get_db)):
    rows = db.query(Asset).filter(Asset.retired == 0).order_by(Asset.id).all()
    return [AssetOut(id=r.id, name=r.name, kind=r.kind, zone=r.zone, status=r.status,
                      hostname=r.hostname or "", ip_address=r.ip_address or "",
                      mac_address=r.mac_address or "", os_name=r.os_name or "",
                      owner=r.owner or "", criticality=r.criticality or "low") for r in rows]


@app.get("/assets")
def legacy_assets(request: Request, db: Session = Depends(get_db)):
    # Browser navigations to /assets must load the SPA; API clients keep JSON.
    if "text/html" in (request.headers.get("accept") or "").lower():
        index = _Path(__file__).resolve().parents[2] / "frontend" / "dist" / "index.html"
        if index.is_file():
            return FileResponse(str(index))
    return api_assets(db)


@app.get("/services", response_model=list[ServiceOut])
def legacy_services(db: Session = Depends(get_db)):
    return api_services(db)


@app.get("/relationships", response_model=list[RelationshipOut])
def legacy_relationships(db: Session = Depends(get_db)):
    return api_relationships(db)


@app.get("/api/assets/{asset_id}")
def api_asset_one(asset_id: int, db: Session = Depends(get_db)):
    r = db.query(Asset).filter(Asset.id == asset_id).first()
    if not r:
        raise HTTPException(404, "asset not found")
    rels = db.query(AssetRelationship).filter(
        ((AssetRelationship.source_id == asset_id) | (AssetRelationship.target_id == asset_id))
    ).all()
    return {"id": r.id, "name": r.name, "kind": r.kind, "hostname": r.hostname,
            "ip_address": r.ip_address or "", "mac_address": r.mac_address or "",
            "owner": r.owner, "os_name": r.os_name, "environment": r.environment, "zone": r.zone,
            "criticality": r.criticality, "criticality_reason": r.criticality_reason,
            "status": r.status, "created_at": r.created_at, "updated_at": r.updated_at,
            "evidence": json.loads(r.evidence_json or "{}"),
            "relationships": [{"id": x.id, "source_type": x.source_type, "source_id": x.source_id,
                               "target_type": x.target_type, "target_id": x.target_id, "rel": x.rel} for x in rels]}


@app.post("/api/assets", status_code=201)
def api_asset_create(body: AssetIn, db: Session = Depends(get_db),
                     authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    r = Asset(**body.model_dump())
    db.add(r)
    db.commit()
    db.refresh(r)
    audit(db, role_of(authorization, x_role), "asset_created", f"id={r.id}")
    protector.notify_event("asset", f"asset {r.id} created")
    return {"id": r.id}


@app.patch("/api/assets/{asset_id}")
def api_asset_patch(asset_id: int, body: dict, db: Session = Depends(get_db),
                    authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    r = db.query(Asset).filter(Asset.id == asset_id).first()
    if not r:
        raise HTTPException(404, "asset not found")
    # "retired" is admin-only (DELETE endpoint); "evidence_json" is written
    # only through the validated collector endpoint below. Allowing either
    # here would let an operator bypass retirement policy or forge evidence
    # that makes future rules evaluate to PASS.
    allowed = {"name", "kind", "hostname", "ip_address", "mac_address", "owner", "os_name",
               "environment", "zone", "criticality", "criticality_reason", "status"}
    for k, v in body.items():
        if k in allowed:
            if isinstance(v, str) and len(v) > 120:
                raise HTTPException(422, f"{k} too long (max 120 chars)")
            setattr(r, k, v)
    r.updated_at = time.time()
    db.commit()
    audit(db, role_of(authorization, x_role), "asset_updated", f"id={asset_id}")
    protector.notify_event("asset", f"asset {asset_id} updated")
    return {"id": asset_id}


@app.delete("/api/assets/{asset_id}")
def api_asset_delete(asset_id: int, db: Session = Depends(get_db),
                     authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("admin", role_of(authorization, x_role))
    r = db.query(Asset).filter(Asset.id == asset_id).first()
    if not r:
        raise HTTPException(404, "asset not found")
    r.retired = 1
    db.commit()
    audit(db, "admin", "asset_retired", f"id={asset_id}")
    protector.notify_event("asset", f"asset {asset_id} retired")
    return {"id": asset_id, "retired": True}


@app.get("/api/services", response_model=list[ServiceOut])
def api_services(db: Session = Depends(get_db)):
    rows = db.query(Service).order_by(Service.id).all()
    return [ServiceOut(id=r.id, name=r.name, zone=r.zone, population_served=r.population_served) for r in rows]


class ServiceIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    zone: str = "central"
    population_served: int = Field(default=0, ge=0)
    rto_minutes: int = Field(default=240, ge=0)
    recovery_procedure: str = ""


@app.post("/api/services", status_code=201)
def api_service_create(body: ServiceIn, db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    r = Service(name=body.name.strip(), zone=body.zone.strip() or "central",
                population_served=body.population_served, rto_minutes=body.rto_minutes,
                recovery_procedure=body.recovery_procedure)
    db.add(r)
    db.commit()
    db.refresh(r)
    audit(db, role_of(authorization, x_role), "service_created", f"id={r.id}")
    protector.notify_event("topology", f"service {r.id} created")
    return {"id": r.id}


@app.get("/api/relationships", response_model=list[RelationshipOut])
def api_relationships(db: Session = Depends(get_db)):
    rows = db.query(AssetRelationship).order_by(AssetRelationship.id).all()
    return [RelationshipOut(id=r.id, source_type=r.source_type, source_id=r.source_id,
                            target_type=r.target_type, target_id=r.target_id, rel=r.rel,
                            provenance=getattr(r, "provenance", None) or "manual",
                            evidence_ref=getattr(r, "evidence_ref", None) or "") for r in rows]


class RelationshipIn(BaseModel):
    source_type: str = "asset"
    source_id: int = 0
    target_type: str = "asset"
    target_id: int = 0
    rel: str = Field(min_length=1)


@app.post("/api/relationships", status_code=201)
def api_relationship_create(body: RelationshipIn, db: Session = Depends(get_db),
                            authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    if body.source_type not in ("asset", "service") or body.target_type not in ("asset", "service"):
        raise HTTPException(422, "source/target type must be asset or service")
    for side, kind, rid in (("source", body.source_type, body.source_id),
                            ("target", body.target_type, body.target_id)):
        exists = (db.query(Asset).filter(Asset.id == rid).first() if kind == "asset"
                  else db.query(Service).filter(Service.id == rid).first())
        if not exists:
            raise HTTPException(404, f"{side} {kind} {rid} not found")
    if db.query(AssetRelationship).filter(
            AssetRelationship.source_type == body.source_type, AssetRelationship.source_id == body.source_id,
            AssetRelationship.target_type == body.target_type, AssetRelationship.target_id == body.target_id,
            AssetRelationship.rel == body.rel).first():
        raise HTTPException(409, "relationship already exists")
    if (body.source_type == "asset" and body.target_type == "asset"
            and body.source_id == body.target_id):
        raise HTTPException(422, "an asset cannot relate to itself")
    r = AssetRelationship(**body.model_dump(), source_note="verified", confidence="high")
    db.add(r)
    db.commit()
    db.refresh(r)
    audit(db, role_of(authorization, x_role), "relationship_created", f"id={r.id}")
    protector.notify_event("topology", f"relationship {r.id} created")
    return {"id": r.id}


@app.delete("/api/relationships/{rid}")
def api_relationship_delete(rid: int, db: Session = Depends(get_db),
                            authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    r = db.query(AssetRelationship).filter(AssetRelationship.id == rid).first()
    if not r:
        raise HTTPException(404, "relationship not found")
    db.delete(r)
    db.commit()
    audit(db, role_of(authorization, x_role), "relationship_deleted", f"id={rid}")
    protector.notify_event("topology", f"relationship {rid} deleted")
    return {"id": rid, "deleted": True}


CSV_COLUMNS = ["name", "kind", "hostname", "ip_address", "mac_address", "owner", "os_name",
               "environment", "zone", "criticality", "criticality_reason", "status"]


class CsvImportIn(BaseModel):
    csv_text: str = Field(min_length=1)
    dry_run: bool = True


@app.post("/api/assets/import")
def api_assets_import(body: CsvImportIn, db: Session = Depends(get_db),
                      authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    """CSV import with validation. dry_run=true previews without writing."""
    require_role("operator", role_of(authorization, x_role))
    if len(body.csv_text.encode()) > 256 * 1024:
        raise HTTPException(413, "CSV exceeds 256 KB limit")
    try:
        reader = csv.DictReader(io.StringIO(body.csv_text))
        headers = [h.strip() if h else "" for h in (reader.fieldnames or [])]
    except Exception:
        raise HTTPException(422, "could not parse CSV header")
    if "name" not in headers:
        raise HTTPException(422, "CSV must include a 'name' column")
    rows, errors = [], []
    for i, raw in enumerate(reader, start=2):
        if i - 1 > 200:
            errors.append({"row": i, "error": "row limit of 200 exceeded; remaining rows ignored"})
            break
        row = {(k.strip() if k else ""): (v.strip() if isinstance(v, str) else v) for k, v in raw.items()}
        if not (row.get("name") or "").strip():
            errors.append({"row": i, "error": "name is required"})
            continue
        clean = {c: row.get(c, "") or "" for c in CSV_COLUMNS}
        if not clean["kind"]:
            clean["kind"] = "server"
        if not clean["zone"]:
            clean["zone"] = "central"
        if not clean["criticality"]:
            clean["criticality"] = "low"
        rows.append(clean)
    existing = {n for (n,) in db.query(Asset.name).all()}
    fresh, skipped = [], 0
    for clean in rows:
        if clean["name"] in existing:
            errors.append({"row": "?", "error": f"duplicate of existing asset '{clean['name']}' (skipped)"})
            skipped += 1
            continue
        existing.add(clean["name"])
        fresh.append(clean)
    created = []
    if not body.dry_run:
        for clean in fresh:
            a = Asset(**{**clean, "evidence_json": "{}"})
            db.add(a)
        db.commit()
        created = [a.id for a in db.query(Asset).order_by(Asset.id.desc()).limit(len(fresh)).all()][::-1]
        audit(db, role_of(authorization, x_role), "assets_imported", f"count={len(fresh)} skipped={skipped}")
    return {"valid": len(fresh), "errors": errors, "preview": fresh[:10], "created_ids": created}


# ---- assessments / findings / risk ----
@app.get("/api/risk/{fid}")
def api_risk_detail(fid: int, db: Session = Depends(get_db)):
    """Backend-calculated risk score with contributing factors (v1 model)."""
    f = db.query(Finding).filter(Finding.id == fid).first()
    if not f:
        raise HTTPException(404, "finding not found")
    rk = db.query(RiskAssessment).filter(RiskAssessment.finding_id == f"{f.rule_id}:{f.asset_id}").first()
    return {"finding_id": fid, "rule_id": f.rule_id, "asset_id": f.asset_id,
            "score": (rk.score if rk else 0), "priority": (rk.priority if rk else "Informational"),
            "factors": (json.loads(rk.factors_json) if rk and rk.factors_json else {}),
            "model": "impact-1.0", "weights": {"severity": 30, "criticality": 20, "exposure": 15,
            "confidence": 10, "exploitability": 10, "privilege": 5, "blast_radius": 5, "controls": 5}}


@app.get("/api/impact")
def api_impact(asset_id: str, db: Session = Depends(get_db)):
    """Direct + downstream service impact for a simulated asset failure."""
    edges, svc_of = impact_engine.split_relationships(db.query(AssetRelationship).all())
    seen = {asset_id}
    parent: dict[str, str] = {}
    queue = [asset_id]
    order = []
    while queue:
        node = queue.pop(0)
        order.append(node)
        for dep in edges.get(node, []):
            if dep not in seen:
                seen.add(dep)
                parent[dep] = node
                queue.append(dep)
    downstream = [a for a in order if a != asset_id]
    affected: dict[str, dict] = {}
    for sid, deps in svc_of.items():
        hit = [d for d in deps if d in seen]
        if hit:
            svc = db.query(Service).filter(Service.id == int(sid)).first() if sid.isdigit() else None
            chain = []
            d = hit[0]
            while d != asset_id:
                chain.append(d)
                d = parent.get(d, asset_id)
            chain.append(asset_id)
            affected[sid] = {"service_id": sid, "service": (svc.name if svc else sid),
                             "direct": hit, "path": list(reversed(chain))}
    return {"asset_id": asset_id, "downstream_assets": downstream,
            "affected_services": sorted(affected.values(), key=lambda x: x["service_id"]),
            "affected_service_count": len(affected),
            "note": "Services counted once by unique ID even when multiple assets support them."}


@app.get("/api/identity")
def api_identity(db: Session = Depends(get_db)):
    """Privileged-account inventory aggregated from asset evidence (read-only)."""
    accounts, known_mfa, total = [], 0, 0
    for a in db.query(Asset).filter(Asset.retired == 0).all():
        try:
            ident = json.loads(a.evidence_json or "{}").get("identity", {})
        except ValueError:
            continue
        for acct in ident.get("privileged_accounts", []):
            mfa = acct.get("mfa")
            entry = {"asset_id": a.id, "asset": a.hostname or a.name,
                     "account": acct.get("name", "unknown"),
                     "mfa": ("enabled" if mfa is True else ("disabled" if mfa is False else "unknown"))}
            if mfa is not None:
                total += 1
                known_mfa += 1 if mfa else 0
            accounts.append(entry)
    return {"accounts": accounts,
            "mfa_coverage": (round(known_mfa / total, 3) if total else None),
            "mfa_unknown": sum(1 for x in accounts if x["mfa"] == "unknown"),
            "note": "Missing MFA evidence is reported as unknown, never as disabled."}


class DetectIn(BaseModel):
    asset_ids: list[int] | None = None
    online: bool = False


class EvidenceIn(BaseModel):
    evidence: dict
    collected_at: float | None = None
    collector_version: str = ""
    source: str = "collector"
    run_detection: bool = False


@app.post("/api/assessments/run")
def api_assessment_run(db: Session = Depends(get_db)):
    """Full detection run: deterministic controls + known-vulnerability matching."""
    result = detection.run_detection(db, scope="all", actor="system")
    return {"run_id": result["run_id"], "findings": result["findings"],
            "summary": {k: result[k] for k in (
                "assets", "results", "outcomes", "vulnerabilities",
                "critical_vulnerabilities", "advisories", "warnings")}}


@app.post("/api/detect")
def api_detect(body: DetectIn | None = None, db: Session = Depends(get_db),
               authorization: str | None = Header(default=None),
               x_role: str | None = Header(default=None)):
    """Run detection for all assets or a selected set, with optional OSV enrichment."""
    body = body or DetectIn()
    return detection.run_detection(
        db, asset_ids=body.asset_ids, online=body.online,
        actor=role_of(authorization, x_role),
    )


@app.get("/api/detection/posture")
def api_detection_posture(db: Session = Depends(get_db)):
    """Evidence coverage, advisory snapshot and last detection run."""
    return detection.posture(db)


@app.post("/api/assets/{asset_id}/detect")
def api_asset_detect(asset_id: int, body: DetectIn | None = None, db: Session = Depends(get_db),
                     authorization: str | None = Header(default=None),
                     x_role: str | None = Header(default=None)):
    asset = db.query(Asset).filter(Asset.id == asset_id, Asset.retired == 0).first()
    if not asset:
        raise HTTPException(404, "asset not found")
    body = body or DetectIn()
    return detection.detect_one(db, asset_id, online=body.online,
                                actor=role_of(authorization, x_role))


@app.get("/api/assets/{asset_id}/evidence")
def api_asset_evidence_get(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id, Asset.retired == 0).first()
    if not asset:
        raise HTTPException(404, "asset not found")
    ev = detection._evidence(asset)
    return {"asset_id": asset.id, "name": asset.name, "hostname": asset.hostname or "",
            "evidence": ev, "meta": detection.evidence_meta(ev)}


@app.post("/api/assets/{asset_id}/evidence")
def api_asset_evidence_push(asset_id: int, body: EvidenceIn, db: Session = Depends(get_db),
                            authorization: str | None = Header(default=None),
                            x_role: str | None = Header(default=None)):
    """Accept read-only evidence from the CivicShield collector agent."""
    role = role_of(authorization, x_role)
    require_role("operator", role)
    asset = db.query(Asset).filter(Asset.id == asset_id, Asset.retired == 0).first()
    if not asset:
        raise HTTPException(404, "asset not found")
    if not isinstance(body.evidence, dict):
        raise HTTPException(422, "evidence must be an object")
    try:
        size = len(json.dumps(body.evidence))
    except (TypeError, ValueError):
        raise HTTPException(422, "evidence must be JSON-serialisable")
    if size > 512_000:
        raise HTTPException(413, "evidence payload too large (limit 512 KB)")
    evidence = dict(body.evidence)
    evidence["collector"] = {
        "source": (body.source or "collector")[:40],
        "version": (body.collector_version or "unknown")[:40],
        "collected_at": body.collected_at or time.time(),
        "hostname": evidence.get("hostname") or asset.hostname or "",
        "received_at": time.time(),
    }
    asset.evidence_json = json.dumps(evidence)
    asset.updated_at = time.time()
    db.commit()
    audit(db, role, "evidence_collected",
          f"asset={asset.id} source={evidence['collector']['source']} bytes={size} "
          f"software={len(vuln_intel.normalize_software(evidence))}")
    protector.notify_event("evidence", f"asset {asset.id} evidence collected")
    out = {"asset_id": asset.id, "collected_at": evidence["collector"]["collected_at"],
           "bytes": size, "accepted_keys": sorted(evidence.keys()),
           "software_count": len(vuln_intel.normalize_software(evidence))}
    if body.run_detection:
        out["detection"] = detection.detect_one(db, asset.id, actor=role)
    return out


@app.get("/api/assessments")
def api_assessments(db: Session = Depends(get_db)):
    return [{"id": r.id, "started_at": r.started_at, "rule_version": r.rule_version,
             "scope": getattr(r, "scope", "all") or "all", "status": r.status}
            for r in db.query(AssessmentRun).order_by(AssessmentRun.id).all()]


@app.get("/api/assessments/{run_id}")
def api_assessment_one(run_id: int, db: Session = Depends(get_db)):
    rows = db.query(AssessmentResult).filter(AssessmentResult.run_id == run_id).all()
    return [{"rule_id": r.rule_id, "asset_id": r.asset_id, "outcome": r.outcome,
             "severity": r.severity, "evidence_ref": r.evidence_ref,
             "source": _finding_source(str(r.rule_id))}
            for r in rows]


@app.get("/api/findings")
def api_findings(db: Session = Depends(get_db)):
    risks = {r.finding_id: r for r in db.query(RiskAssessment).all()}
    out = []
    for f in db.query(Finding).order_by(Finding.id).all():
        key = f"{f.rule_id}:{f.asset_id}"
        rk = risks.get(key)
        out.append({"id": f.id, "rule_id": f.rule_id, "asset_id": f.asset_id, "severity": f.severity,
                    "status": f.status, "detail": f.detail, "workflow": f.workflow or "open",
                    "assignee": f.assignee or "",
                    "source": _finding_source(str(f.rule_id)),
                    "score": (rk.score if rk else 0), "priority": (rk.priority if rk else "Informational")})
    return out


class FindingPatch(BaseModel):
    workflow: str = Field(min_length=1)
    assignee: str = ""
    reason: str = ""


@app.patch("/api/findings/{fid}")
def api_finding_patch(fid: int, body: FindingPatch, db: Session = Depends(get_db),
                      authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    """Acknowledge, assign, investigate, resolve, or mark false positive â€” with a recorded reason."""
    require_role("operator", role_of(authorization, x_role))
    f = db.query(Finding).filter(Finding.id == fid).first()
    if not f:
        raise HTTPException(404, "finding not found")
    if body.workflow not in ("open", "acknowledged", "investigating", "resolved", "false_positive"):
        raise HTTPException(422, "unknown workflow state")
    if body.workflow in ("resolved", "false_positive") and not body.reason.strip():
        raise HTTPException(422, "resolving or dismissing a finding requires a reason")
    f.workflow, f.assignee, f.resolution_reason = body.workflow, body.assignee, body.reason[:2000]
    db.commit()
    audit(db, role_of(authorization, x_role), "finding_workflow",
          f"id={fid} workflow={body.workflow} assignee={body.assignee} reason={body.reason[:200]}")
    return {"id": fid, "workflow": f.workflow, "assignee": f.assignee}


@app.get("/api/findings/{fid}")
def api_finding_one(fid: int, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == fid).first()
    if not f:
        raise HTTPException(404, "finding not found")
    return {"id": f.id, "rule_id": f.rule_id, "asset_id": f.asset_id, "severity": f.severity,
            "status": f.status, "detail": f.detail}


@app.post("/api/findings/{fid}/explain")
def api_explain(fid: int, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == fid).first()
    if not f:
        raise HTTPException(404, "finding not found")
    try:
        from app.ai import ai_service
        from app.ai.schemas import FindingContext
        plan = ai_service.generate_remediation(FindingContext(finding_id=str(f.id), rule_id=f.rule_id,
                                                              title=f.rule_id, severity=f.severity,
                                                              asset_id=str(f.asset_id), evidence=[f.detail]))
        return {"finding_id": str(f.id), "explanation": plan.plain_language, "model_used": plan.model_used}
    except Exception as e:
        return {"finding_id": str(f.id), "explanation": f"{f.rule_id}: {f.detail}", "model_used": "fallback"}


@app.post("/api/findings/{fid}/remediation-plan")
def api_remediation_plan(fid: int, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == fid).first()
    if not f:
        raise HTTPException(404, "finding not found")
    try:
        from app.ai import ai_service
        from app.ai.schemas import FindingContext
        plan = ai_service.generate_remediation(FindingContext(finding_id=str(f.id), rule_id=f.rule_id,
                                                              title=f.rule_id, severity=f.severity,
                                                              asset_id=str(f.asset_id), evidence=[f.detail]))
        return plan.model_dump()
    except Exception:
        # Schema-validated offline fallback: never return a hand-built dict
        # missing required plan fields.
        from app.ai.deterministic_fallback import fallback_plan
        from app.ai.schemas import FindingContext as Ctx
        return fallback_plan(Ctx(finding_id=str(f.id), rule_id=f.rule_id,
                                 title=f.rule_id, severity=f.severity,
                                 asset_id=str(f.asset_id),
                                 evidence=[f.detail] if f.detail else [])).model_dump()


# ---- remediation lifecycle lives in app.fixpilot_router (single API) ----
# Finding-scoped helpers (explain + remediation-plan preview) stay here because
# the MCP server and the Findings page use them directly.


# ---- recovery ----
class ScenarioIn(BaseModel):
    scenario_id: str = "app-outage"


SCENARIO_DEFS = {
    "app-loss": {"name": "Loss of application server", "failed_assets": ["4"]},
    "privilege-compromise": {"name": "Privileged account compromise", "failed_assets": ["1"]},
    "ransomware-sim": {"name": "Simulated ransomware (non-production)", "failed_assets": ["5"]},
    "gateway-loss": {"name": "Network gateway failure", "failed_assets": ["6"]},
    "monitoring-loss": {"name": "Loss of monitoring visibility", "failed_assets": ["9"]},
    "backup-loss": {"name": "Backup server unavailable", "failed_assets": ["7"]},
    "dual-failure": {"name": "Simultaneous failure of two dependent components", "failed_assets": ["4", "5"]},
}


@app.post("/api/recovery/scenarios")
def api_recovery_scenarios():
    return [{"id": sid, **spec} for sid, spec in SCENARIO_DEFS.items()]


@app.get("/api/recovery/readiness")
def api_recovery_readiness(db: Session = Depends(get_db)):
    return {"services": review.service_readiness(db),
            "note": "A service without a documented procedure, backup dependency, or RTO is not shown as ready."}


@app.post("/api/recovery/runs")
def api_recovery_run(body: ScenarioIn, db: Session = Depends(get_db)):
    sim = _recovery_sim
    spec = SCENARIO_DEFS.get(body.scenario_id)
    if not spec:
        raise HTTPException(404, "unknown scenario")
    graph, svc_deps = impact_engine.split_relationships(db.query(AssetRelationship).all())
    affected: set[str] = set()
    for fa in spec["failed_assets"]:
        affected.add(fa)
        affected.update(sim.dependents(graph, fa))
    order = sim.restoration_order(graph, sorted(affected))
    backups = {b.asset_id: bool(b.immutable_backup) for b in db.query(BackupRecord).all()}
    svc_names = {str(s.id): s.name for s in db.query(Service).all()}
    affected_services = sorted(sid for sid, deps in svc_deps.items() if any(d in affected for d in deps))
    steps = sim.plan_steps(order, backups)
    done: dict[str, str] = {}
    ok = fail = 0
    for st in steps:
        sim.verify_step(st, done, backups)
        done[st.id] = st.status
        ok, fail = ok + (st.status == "success"), fail + (st.status != "success")
    rto = {str(s.id): (s.rto_minutes or 240) for s in db.query(Service).all()}
    total = sum(s.est_minutes for s in steps)
    res = {"scenario": {"id": body.scenario_id, "name": spec["name"], "failed_assets": spec["failed_assets"]},
           "order": order, "affected_assets": sorted(affected),
           "affected_services": [svc_names.get(sid, sid) for sid in affected_services],
           "steps": [{"id": s.id, "asset": s.asset, "action": s.action, "status": s.status,
                      "note": s.note, "est_minutes": s.est_minutes} for s in steps],
           "metrics": {"scenario": body.scenario_id, "affected_assets": len(affected),
                       "affected_services": len(affected_services), "dependencies_required": len(order),
                       "backups_available": sum(1 for a in order if backups.get(a)),
                       "steps_success": ok, "steps_failed": fail, "simulated_minutes": total,
                       "blockers": [s.id for s in steps if s.status != "success"],
                       "rto_met": {svc_names.get(sid, sid): total <= rto.get(sid, 240) for sid in affected_services}}}
    from app.models.models import RecoveryRun as RR
    row = RR(scenario_id=body.scenario_id, result_json=json.dumps(res))
    db.add(row)
    db.commit()
    db.refresh(row)
    audit(db, "operator", "recovery_run", f"scenario={body.scenario_id}")
    return {"run_id": row.id, **res}


@app.get("/api/recovery/runs/{run_id}")
def api_recovery_one(run_id: int, db: Session = Depends(get_db)):
    from app.models.models import RecoveryRun as RR
    r = db.query(RR).filter(RR.id == run_id).first()
    if not r:
        raise HTTPException(404, "run not found")
    return {"run_id": r.id, "result": json.loads(r.result_json)}


@app.post("/api/recovery/runs/{run_id}/recommendations")
def api_recovery_recommendations(run_id: int, db: Session = Depends(get_db),
                                 authorization: str | None = Header(default=None),
                                 x_role: str | None = Header(default=None)):
    """AI-assisted remediation for assets taken down in a recovery scenario.

    For each scenario failed asset (plus any non-success step asset) with open
    findings, generates and stores one FixPilot plan (cap 5 plans per call).
    Assets without findings are reported honestly instead of inventing
    recommendations.
    """
    require_role("operator", role_of(authorization, x_role))
    _check_rate("recovery:recommendations")
    import uuid
    from app.ai import ai_service
    from app.ai.schemas import FindingContext
    from app.fixpilot_store import PlanRecord, save_plan
    from app.models.models import RecoveryRun as RR
    r = db.query(RR).filter(RR.id == run_id).first()
    if not r:
        raise HTTPException(404, "run not found")
    res = json.loads(r.result_json)
    steps = {str(s.get("asset") or ""): s for s in res.get("steps", [])}
    targets = list(dict.fromkeys(
        [str(a) for a in res.get("scenario", {}).get("failed_assets", [])]
        + [aid for aid, s in steps.items() if s.get("status") != "success"]))
    names = {str(a.id): (a.name or "") for a in db.query(Asset).all()}
    recs: list = []
    planned = 0
    for aid in targets:
        s = steps.get(aid, {})
        base = {"asset_id": aid, "asset_name": names.get(aid, aid),
                "step_id": s.get("id", ""), "step_status": s.get("status", ""),
                "step_note": s.get("note", ""), "finding_id": None,
                "plan_id": None, "status": "no_findings"}
        if planned >= 5:
            base["note"] = "Plan cap reached (5); review the remaining findings manually."
            recs.append(base)
            continue
        f = (db.query(Finding)
             .filter(Finding.asset_id == aid,
                     ~Finding.workflow.in_(("resolved", "false_positive")))
             .order_by(Finding.id).first())
        if f is None:
            base["note"] = ("No open findings recorded for this asset - run evidence "
                            "collection/detection first; no recommendation invented.")
            recs.append(base)
            continue
        plan = ai_service.generate_remediation(FindingContext(
            finding_id=str(f.id), rule_id=f.rule_id or "UNKNOWN",
            title=f.rule_id or "", severity=f.severity or "unknown",
            asset_id=str(f.asset_id or ""),
            evidence=[f.detail or "",
                      f"recovery step {s.get('id', '')}: {s.get('note', '')}"]))
        rec = save_plan(PlanRecord(id=f"plan-{uuid.uuid4().hex[:8]}",
                                   finding_id=str(f.id), payload=plan.model_dump()))
        planned += 1
        base.update({"finding_id": f.id, "rule_id": f.rule_id, "plan_id": rec.id,
                     "status": "planned",
                     "plain_language": rec.payload.get("plain_language", ""),
                     "corrective_action": rec.payload.get("corrective_action", ""),
                     "model_used": rec.payload.get("model_used", "unknown"),
                     "note": ""})
        recs.append(base)
    return {"run_id": run_id, "recommendations": recs}


# ---- incidents / threat intel / audit / reports ----
class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    severity: str = "medium"
    commander: str = Field(default="", max_length=120)


def _incident_hosts_for(db: Session, incident_ids: list) -> dict:
    """Resolve affected host labels for incidents from events, findings and text."""
    from app.aidr.models import SecurityEvent
    from app.models.models import IncidentFindingLink as _Link
    ids = [int(i) for i in incident_ids if i is not None]
    if not ids:
        return {}
    assets = {str(a.id): a for a in db.query(Asset).filter(Asset.retired == 0).all()}
    out: dict = {}

    def _add(iid, aid="", hostname=""):
        aid_s = str(aid or "")
        asset = assets.get(aid_s)
        label = ((asset.hostname or asset.name) if asset is not None else (hostname or ""))
        if not label and aid_s:
            label = asset.name if asset is not None else f"asset #{aid_s}"
        label = str(label or "").strip()
        if label:
            out.setdefault(int(iid), set()).add(label)

    try:
        for iid, aid, host in (db.query(SecurityEvent.incident_id, SecurityEvent.asset_id, SecurityEvent.hostname)
                               .filter(SecurityEvent.incident_id.in_(ids)).all()):
            _add(iid, aid, host)
    except Exception:
        pass
    try:
        rows = (db.query(_Link.incident_id, Finding.asset_id)
                .join(Finding, Finding.id == _Link.finding_id)
                .filter(_Link.incident_id.in_(ids)).all())
        for iid, aid in rows:
            _add(iid, aid, "")
    except Exception:
        pass
    try:
        titles = {iid: (title or "") for iid, title in
                  db.query(Incident.id, Incident.title).filter(Incident.id.in_(ids)).all()}
        details: dict = {}
        for iid, detail in (db.query(IncidentEvent.incident_id, IncidentEvent.detail)
                            .filter(IncidentEvent.incident_id.in_(ids)).all()):
            details.setdefault(iid, []).append(detail or "")
        for iid in ids:
            blob = " ".join([titles.get(iid, ""), *details.get(iid, [])]).lower()
            if not blob.strip():
                continue
            for aid_s, asset in assets.items():
                for cand in (asset.hostname, asset.name):
                    cand_s = str(cand or "").strip().lower()
                    if len(cand_s) >= 3 and re.search(r"(?<![a-z0-9])" + re.escape(cand_s) + r"(?![a-z0-9])", blob):
                        _add(iid, aid_s, "")
                        break
    except Exception:
        pass
    return {iid: sorted(labels) for iid, labels in out.items()}


@app.post("/api/incidents", status_code=201)
def api_incident_create(body: IncidentIn, db: Session = Depends(get_db)):
    if body.severity not in ("critical", "high", "medium", "low"):
        raise HTTPException(422, "unknown severity")
    now = time.time()
    r = Incident(title=body.title, severity=body.severity, commander=body.commander,
                 source="manual", created_at=now, updated_at=now, last_event_at=now)
    db.add(r)
    db.commit()
    db.refresh(r)
    audit(db, "operator", "incident_created", f"id={r.id} severity={r.severity}")
    return aidr_service.serialize_incident_row(r)


@app.get("/api/incidents")
def api_incidents(db: Session = Depends(get_db)):
    rows = (db.query(Incident)
            .order_by(func.coalesce(Incident.last_event_at, Incident.created_at).desc())
            .all())
    hosts = _incident_hosts_for(db, [r.id for r in rows])
    out = []
    for r in rows:
        item = aidr_service.serialize_incident_row(r)
        item["affected_hosts"] = hosts.get(r.id, [])
        out.append(item)
    return out


CONTAINMENT_BY_CATEGORY = {
    "identity": ["Disable or scope the affected privileged accounts", "Force credential rotation on linked identities", "Require MFA before re-enabling access"],
    "asset": ["Restrict remote administration to the management network", "Tighten firewall ingress to required sources", "Disable unnecessary services on the host"],
    "endpoint": ["Verify endpoint protection is installed and current", "Confirm centralized logging captures the host", "Extend monitoring coverage before closing"],
    "backup": ["Verify an offline or immutable backup copy exists", "Run a recovery test and record the result", "Confirm the recovery procedure is documented"],
}


def _incident_or_404(db: Session, iid: int) -> Incident:
    r = db.query(Incident).filter(Incident.id == iid).first()
    if not r:
        raise HTTPException(404, "incident not found")
    return r


@app.get("/api/incidents/{iid}")
def api_incident_detail(iid: int, db: Session = Depends(get_db)):
    from app.models.models import IncidentFindingLink as Link
    from app.aidr.models import AiDRReview, ResponseAction, SecurityEvent
    inc = _incident_or_404(db, iid)
    events = db.query(IncidentEvent).filter(IncidentEvent.incident_id == iid).order_by(IncidentEvent.ts).all()
    links = db.query(Link).filter(Link.incident_id == iid).all()
    findings = []
    for lk in links:
        f = db.query(Finding).filter(Finding.id == lk.finding_id).first()
        if f:
            findings.append({"id": f.id, "rule_id": f.rule_id, "asset_id": f.asset_id,
                             "severity": f.severity, "status": f.status, "detail": f.detail})
    aidr_events = (db.query(SecurityEvent).filter(SecurityEvent.incident_id == iid)
                   .order_by(SecurityEvent.ts.desc(), SecurityEvent.id.desc()).limit(200).all())
    reviews = (db.query(AiDRReview).filter(AiDRReview.incident_id == iid)
               .order_by(AiDRReview.id.desc()).limit(20).all())
    actions = (db.query(ResponseAction).filter(ResponseAction.incident_id == iid)
               .order_by(ResponseAction.id.desc()).limit(100).all())
    base = aidr_service.serialize_incident_row(inc)
    affected_hosts = _incident_hosts_for(db, [inc.id]).get(inc.id, [])
    return {**base,
            "affected_hosts": affected_hosts,
            "events": [{"id": e.id, "ts": e.ts, "kind": e.kind, "detail": e.detail} for e in events],
            "findings": findings,
            "ai_events": [aidr_service.serialize_event(e) for e in aidr_events],
            "reviews": [aidr_service.serialize_review(r) for r in reviews],
            "actions": [aidr_service.serialize_action(a) for a in actions]}


_WAR_PRESENCE: dict = {}
_WAR_PRESENCE_LOCK = threading.Lock()


def _war_presence_join(iid: int, client_id: str, username: str, role: str) -> None:
    now = time.time()
    with _WAR_PRESENCE_LOCK:
        bucket = _WAR_PRESENCE.setdefault(int(iid), {})
        bucket[client_id] = {"client_id": client_id, "username": username or "responder",
                             "role": role or "viewer", "joined_at": now, "last_seen": now}


def _war_presence_touch(iid: int, client_id: str) -> None:
    with _WAR_PRESENCE_LOCK:
        entry = _WAR_PRESENCE.get(int(iid), {}).get(client_id)
        if entry is not None:
            entry["last_seen"] = time.time()


def _war_presence_leave(iid: int, client_id: str) -> None:
    with _WAR_PRESENCE_LOCK:
        bucket = _WAR_PRESENCE.get(int(iid))
        if bucket is not None:
            bucket.pop(client_id, None)
            if not bucket:
                _WAR_PRESENCE.pop(int(iid), None)


def _war_presence_snapshot(iid: int, ttl: float = 12.0) -> list:
    now = time.time()
    out = []
    with _WAR_PRESENCE_LOCK:
        bucket = _WAR_PRESENCE.get(int(iid), {})
        for cid in [c for c, e in bucket.items() if now - float(e.get("last_seen") or 0) > ttl]:
            bucket.pop(cid, None)
        for e in bucket.values():
            out.append({"client_id": e.get("client_id"), "username": e.get("username"),
                        "role": e.get("role"), "joined_at": e.get("joined_at")})
    out.sort(key=lambda e: (e.get("joined_at") or 0, e.get("username") or ""))
    return out


def _war_signature(db: Session, iid: int):
    from app.aidr.models import AiDRReview, ResponseAction, SecurityEvent
    from app.models.models import IncidentEvent
    inc = db.query(Incident).filter(Incident.id == iid).first()
    if inc is None:
        return None
    ec = db.query(func.count(IncidentEvent.id)).filter(IncidentEvent.incident_id == iid).scalar() or 0
    et = db.query(func.max(IncidentEvent.ts)).filter(IncidentEvent.incident_id == iid).scalar() or 0
    acts = tuple(db.query(ResponseAction.id, ResponseAction.status)
                 .filter(ResponseAction.incident_id == iid).order_by(ResponseAction.id).all())
    reviews = db.query(func.count(AiDRReview.id)).filter(AiDRReview.incident_id == iid).scalar() or 0
    se = db.query(func.count(SecurityEvent.id)).filter(SecurityEvent.incident_id == iid).scalar() or 0
    st = db.query(func.max(SecurityEvent.ts)).filter(SecurityEvent.incident_id == iid).scalar() or 0
    return (inc.status, inc.severity, inc.ai_status, inc.updated_at, inc.event_count,
            inc.commander, inc.assignee, inc.title, ec, et, acts, reviews, se, st)


@app.get("/api/incidents/{iid}/stream")
async def api_incident_stream(iid: int, request: Request,
                              authorization: str | None = Header(default=None),
                              x_role: str | None = Header(default=None),
                              x_tenant: str | None = Header(default=None)):
    """Server-Sent Events: live incident detail + responder presence for War Room."""
    from fastapi.responses import StreamingResponse
    import asyncio
    import uuid as _uuid

    role = role_of(authorization, x_role)
    require_role("viewer", role)
    actor = governance.actor_of(authorization, x_role, request.headers.get("x-user"))
    client_id = (request.headers.get("x-war-client") or f"war-{_uuid.uuid4().hex[:12]}")[:80]
    db0 = SessionLocal()
    try:
        if db0.get(Incident, iid) is None:
            raise HTTPException(404, "incident not found")
    finally:
        db0.close()
    tenant = (x_tenant or "live").strip() or "live"

    async def gen():
        tok = None
        try:
            from app import tenants as _tenants
            tok = _tenants.set_tenant(tenant)
        except Exception:  # noqa: BLE001
            tok = None
        _war_presence_join(iid, client_id, actor, role)
        last_sig = None
        last_emit = 0.0
        try:
            while True:
                if await request.is_disconnected():
                    break
                now = time.time()
                _war_presence_touch(iid, client_id)
                presence = _war_presence_snapshot(iid)
                db = SessionLocal()
                try:
                    sig = _war_signature(db, iid)
                    if sig is None:
                        yield f"event: gone\ndata: {json.dumps({'incident_id': iid, 'gone': True})}\n\n"
                        break
                    full_sig = (sig, tuple((p["client_id"], p["username"], p["role"]) for p in presence))
                    if full_sig != last_sig or now - last_emit >= 15:
                        detail = api_incident_detail(iid, db)
                        st = aidr_service.get_settings(db)
                        settings = {k: st.get(k) for k in (
                            "mode", "mode_short", "mode_label", "mode_tone", "high_alert",
                            "auto_approve_enabled", "auto_approve_actions", "auto_approve_min_severity")}
                        payload = {"incident": detail, "presence": presence,
                                   "client_id": client_id, "settings": settings, "ts": now}
                        yield f"event: snapshot\ndata: {json.dumps(payload, default=str)}\n\n"
                        last_sig = full_sig
                        last_emit = now
                except Exception as exc:  # noqa: BLE001
                    try:
                        yield f"event: error\ndata: {json.dumps({'detail': str(exc)[:200]})}\n\n"
                    except Exception:  # noqa: BLE001
                        pass
                finally:
                    db.close()
                await asyncio.sleep(1.2)
        finally:
            _war_presence_leave(iid, client_id)
            if tok is not None:
                try:
                    from app import tenants as _tenants
                    _tenants.reset_tenant(tok)
                except Exception:  # noqa: BLE001
                    pass

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache, no-transform",
                                      "X-Accel-Buffering": "no", "Connection": "keep-alive"})


class IncidentPatch(BaseModel):
    status: str | None = None
    commander: str | None = Field(default=None, max_length=120)
    assignee: str | None = Field(default=None, max_length=120)
    severity: str | None = None


@app.patch("/api/incidents/{iid}")
def api_incident_patch(iid: int, body: IncidentPatch, db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    inc = _incident_or_404(db, iid)
    changes = []
    if body.status is not None:
        if body.status not in ("open", "contained", "resolved"):
            raise HTTPException(422, "status must be open, contained, or resolved")
        inc.status = body.status
        if body.status == "resolved":
            inc.closed_at = time.time()
        changes.append(f"status={body.status}")
    if body.commander is not None:
        inc.commander = body.commander
        changes.append(f"commander={body.commander}")
    if body.assignee is not None:
        inc.assignee = body.assignee
        changes.append(f"assignee={body.assignee}")
    if body.severity is not None:
        if body.severity not in ("critical", "high", "medium", "low"):
            raise HTTPException(422, "unknown severity")
        inc.severity = body.severity
        changes.append(f"severity={body.severity}")
    if not changes:
        raise HTTPException(422, "nothing to update")
    inc.updated_at = time.time()
    db.add(IncidentEvent(incident_id=iid, kind="decision", detail="Updated: " + ", ".join(changes)))
    db.commit()
    audit(db, role_of(authorization, x_role), "incident_status", f"id={iid} " + " ".join(changes))
    return {"id": iid, "status": inc.status, "severity": inc.severity, "commander": inc.commander}


class IncidentEventIn(BaseModel):
    kind: str = Field(default="observed")
    detail: str = Field(min_length=1)


@app.post("/api/incidents/{iid}/events", status_code=201)
def api_incident_event(iid: int, body: IncidentEventIn, db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    _incident_or_404(db, iid)
    if body.kind not in ("observed", "interpretation", "suggestion", "decision", "evidence", "note"):
        raise HTTPException(422, "kind must be observed, interpretation, suggestion, decision, evidence, or note")
    e = IncidentEvent(incident_id=iid, kind=body.kind, detail=body.detail[:2000])
    db.add(e)
    db.commit()
    db.refresh(e)
    return {"id": e.id, "ts": e.ts, "kind": e.kind, "detail": e.detail}


@app.post("/api/incidents/{iid}/findings/{fid}", status_code=201)
def api_incident_link(iid: int, fid: int, db: Session = Depends(get_db),
                      authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    from app.models.models import IncidentFindingLink as Link
    require_role("operator", role_of(authorization, x_role))
    _incident_or_404(db, iid)
    if not db.query(Finding).filter(Finding.id == fid).first():
        raise HTTPException(404, "finding not found")
    if db.query(Link).filter(Link.incident_id == iid, Link.finding_id == fid).first():
        raise HTTPException(409, "finding already linked")
    db.add(Link(incident_id=iid, finding_id=fid))
    db.commit()
    audit(db, role_of(authorization, x_role), "incident_link", f"incident={iid} finding={fid}")
    return {"incident_id": iid, "finding_id": fid}


@app.delete("/api/incidents/{iid}/findings/{fid}")
def api_incident_unlink(iid: int, fid: int, db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None), x_role: str | None = Header(default=None)):
    from app.models.models import IncidentFindingLink as Link
    require_role("operator", role_of(authorization, x_role))
    lk = db.query(Link).filter(Link.incident_id == iid, Link.finding_id == fid).first()
    if not lk:
        raise HTTPException(404, "link not found")
    db.delete(lk)
    db.commit()
    return {"incident_id": iid, "finding_id": fid, "unlinked": True}


@app.post("/api/incidents/{iid}/summary")
def api_incident_summary(iid: int, db: Session = Depends(get_db)):
    """AI-assisted incident summary grounded in recorded events and linked findings."""
    detail = api_incident_detail(iid, db)
    _inames = {str(a.id): (a.hostname or a.name or f"#{a.id}")
               for a in db.query(Asset).filter(Asset.retired == 0).all()}
    facts = [f"{f['rule_id']} on {_inames.get(str(f['asset_id']), '#' + str(f['asset_id']))} "
             f"({f['severity']})" for f in detail["findings"]]
    observed = [e["detail"] for e in detail["events"] if e["kind"] in ("observed", "evidence")]
    gaps = [] if detail.get("commander") else ["No commander assigned"]
    if any("BG-ID" in f["rule_id"] for f in detail["findings"]):
        gaps.append("Unknown MFA status on some linked identity evidence")
    try:
        from app.ai import ai_service
        from app.ai.schemas import FindingContext
        plan = ai_service.generate_remediation(FindingContext(
            finding_id=f"incident-{iid}", rule_id="INCIDENT-SUMMARY",
            title=detail["title"], severity=detail.get("severity", "medium"),
            asset_id="", evidence=observed + facts))
        summary, model = plan.plain_language, plan.model_used
    except Exception:
        summary = (f"Incident #{iid} '{detail['title']}' [{detail['status']}]: "
                   f"{len(detail['events'])} recorded events, {len(detail['findings'])} linked findings. " +
                   ("Key facts: " + "; ".join(facts) + ". " if facts else "No findings linked yet. "))
        model = "fallback"
    return {"incident_id": iid, "summary": summary, "model_used": model,
            "missing_evidence": gaps, "simulated": True,
            "note": "Summary only â€” timestamps and events are never invented."}


@app.get("/api/incidents/{iid}/report")
def api_incident_report(iid: int, format: str = "json", db: Session = Depends(get_db)):
    """Structured incident report: status, timeline, linked findings, derived containment."""
    detail = api_incident_detail(iid, db)
    steps: list[str] = []
    for f in detail["findings"]:
        cat = "identity" if f["rule_id"].startswith("BG-ID") else (
            "endpoint" if f["rule_id"].startswith("BG-ENDP") else (
                "backup" if f["rule_id"].startswith("BG-BKP") else "asset"))
        for s in CONTAINMENT_BY_CATEGORY[cat]:
            if s not in steps:
                steps.append(s)
    decisions = [e["detail"] for e in detail["events"] if e["kind"] == "decision"]
    payload = {**detail, "containment": steps, "decisions": decisions,
               "synthetic_note": "Disruptive containment actions require human approval and are never executed automatically."}
    if format == "pdf":
        from app import pdf_reports
        content = pdf_reports.incident_pdf(payload)
        return Response(content=content, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="incident-{iid}.pdf"'})
    if format != "json":
        raise HTTPException(422, "format must be json or pdf")
    return payload


@app.get("/api/incidents/{iid}/handoff")
def api_incident_handoff(iid: int, db: Session = Depends(get_db)):
    """War Room handoff package generated from live incident records (markdown)."""
    detail = api_incident_detail(iid, db)
    ready = None
    try:
        from app.aidr import readiness as aidr_readiness
        ready = aidr_readiness.compute(db)
    except Exception:  # noqa: BLE001
        ready = None
    events = detail.get("events") or []
    ai_events = detail.get("ai_events") or []
    reviews = detail.get("reviews") or []
    actions = detail.get("actions") or []
    hosts = detail.get("affected_hosts") or []
    latest = reviews[0] if reviews else None
    pending = [a for a in actions if a.get("status") == "pending_approval"]
    history = [a for a in actions if a.get("status") != "pending_approval"]
    notes = [e for e in events if e.get("kind") == "note"]

    def _ts(val: Any, fmt: str = "%Y-%m-%d %H:%M UTC") -> str:
        try:
            return time.strftime(fmt, time.gmtime(float(val or 0)))
        except Exception:  # noqa: BLE001
            return "unknown time"

    lines: List[str] = [f"# CivicShield War Room Handoff — Incident #{detail['id']}", ""]
    lines.append(f"**Title:** {detail.get('title') or ''}")
    lines.append(f"**Severity:** {detail.get('severity') or ''} · **Status:** {detail.get('status') or ''} · **AI review:** {detail.get('ai_status') or 'pending'}")
    lines.append(f"**Commander:** {detail.get('commander') or 'unassigned'} · **Affected hosts:** {', '.join(hosts) if hosts else 'none identified'}")
    lines.append(f"**Generated:** {_ts(time.time())}")
    lines.append("")
    lines.append("## Situation summary")
    if latest and latest.get("summary"):
        lines.append(str(latest.get("summary"))[:1500])
    else:
        lines.append(detail.get("ai_summary") or
                     f"Incident #{detail['id']} — {detail.get('title')}. "
                     f"{len(ai_events)} correlated security event(s), {len(events)} timeline entr{'y' if len(events) == 1 else 'ies'}.")
    lines.append("")
    if latest:
        lines.append("## AI triage")
        lines.append(f"- Model: {latest.get('model')} · Severity: {latest.get('severity')} · Confidence: {round(float(latest.get('confidence') or 0) * 100)}%")
        mitre = latest.get("mitre_techniques") or []
        if mitre:
            lines.append(f"- MITRE ATT&CK: {', '.join(str(m) for m in mitre)}")
        for step in (latest.get("next_steps") or [])[:8]:
            lines.append(f"- Next: {step}")
        lines.append("")
    if notes:
        lines.append("## War Room notes")
        for e in notes[-20:]:
            lines.append(f"- {_ts(e.get('ts'), '%H:%M UTC')} — {e.get('detail')}")
        lines.append("")
    lines.append("## Timeline")
    for e in events[-20:]:
        lines.append(f"- {_ts(e.get('ts'))} [{e.get('kind')}] {e.get('detail')}")
    if not events:
        lines.append("- No timeline entries recorded.")
    lines.append("")
    lines.append("## Evidence highlights")
    for ev in ai_events[:8]:
        msg = str(ev.get("message") or "").replace("\n", " ")[:260]
        lines.append(f"- {_ts(ev.get('ts'))} [{ev.get('severity')}] {ev.get('source')} "
                     f"{ev.get('action') or ev.get('category')} on {ev.get('hostname') or 'host'}: {msg}")
    if not ai_events:
        lines.append("- No correlated security events.")
    lines.append("")
    lines.append("## Response actions")
    if pending:
        lines.append("Pending approval:")
        for a in pending:
            lines.append(f"- #{a.get('id')} {a.get('action_type')} {a.get('target')} — {a.get('reason') or ''} ({a.get('status')})")
    if history:
        lines.append("History:")
        for a in history[:15]:
            lines.append(f"- #{a.get('id')} {a.get('action_type')} {a.get('target')} — {a.get('status')} · approved by {a.get('approved_by') or '-'}")
    if not pending and not history:
        lines.append("- No response actions recorded.")
    lines.append("")
    if ready:
        overall = ready.get("overall") or {}
        layers = overall.get("layers") or {}
        lines.append("## Control readiness")
        lines.append(f"- Overall: {overall.get('score')}% ({overall.get('grade')}) · "
                     f"{overall.get('connected')} connected, {overall.get('partial')} partial, {overall.get('missing')} gaps")
        if layers:
            lines.append("- " + " · ".join(f"{v.get('label')}: {v.get('score')}%" for v in layers.values()))
        agents = ready.get("agents") or []
        for a in agents[:8]:
            if hosts and not any(str(a.get("hostname") or "") == str(h) or str(h) in str(a.get("hostname") or "") for h in hosts):
                continue
            lines.append(f"- Agent {a.get('hostname')}: {'online' if a.get('online') else 'offline'}, "
                         f"events 24h {a.get('events_24h')}, EDR {'on' if a.get('edr') else 'off'}, "
                         f"response {'on' if a.get('response') else 'off'}, firewall {'on' if a.get('firewall') else 'off'}")
        lines.append("")
    lines.append("## Open items")
    open_items: List[str] = []
    if pending:
        open_items.append(f"{len(pending)} response action(s) awaiting operator approval.")
    if detail.get("status") in ("open", "contained"):
        open_items.append(f"Incident is still {detail.get('status')} — confirm containment and resolve when cleared.")
    if detail.get("ai_status") in ("", "pending"):
        open_items.append("Run AI triage to attach a review and recommended actions.")
    for n in notes[-3:]:
        open_items.append(f"Follow up on note: {n.get('detail')}")
    if open_items:
        for item in open_items:
            lines.append(f"- {item}")
    else:
        lines.append("- No open items recorded.")
    lines.append("")
    lines.append("_Generated from live CivicShield records. No timestamps or evidence were invented._")
    return {"incident_id": detail["id"], "title": detail.get("title"),
            "generated_at": time.time(), "markdown": "\n".join(lines),
            "readiness": ready.get("overall") if ready else None}


@app.get("/api/audit")
def api_audit(db: Session = Depends(get_db)):
    return [{"id": r.id, "actor": r.actor, "action": r.action, "detail": r.detail}
            for r in db.query(AuditEvent).order_by(AuditEvent.id.desc()).limit(200).all()]


@app.get("/api/assessments/{run_id}/export")
def api_assessment_export(run_id: int, format: str = "json", db: Session = Depends(get_db)):
    rows = db.query(AssessmentResult).filter(AssessmentResult.run_id == run_id).all()
    data = [{"rule_id": r.rule_id, "asset_id": r.asset_id, "outcome": r.outcome,
             "severity": r.severity, "evidence_ref": r.evidence_ref} for r in rows]
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["rule_id", "asset_id", "outcome", "severity"])
        for d in data:
            w.writerow([_csv_cell(d["rule_id"]), _csv_cell(d["asset_id"]), _csv_cell(d["outcome"]), _csv_cell(d["severity"])])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")
    return {"run_id": run_id, "results": data}


def _csv_cell(v: object) -> str:
    """Formula-injection guard: neutralize spreadsheet formulas in exported text."""
    s = "" if v is None else str(v)
    return ("'" + s) if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@app.get("/api/review/posture")
def api_review_posture(focus: str = "all", audience: str = "technical",
                       db: Session = Depends(get_db)):
    """Evidence-grounded review for the dashboard and AI/MCP agents."""
    return review.build_review(db, focus=focus, audience=audience)


@app.get("/api/reports/posture")
def api_reports_posture(format: str = "json", db: Session = Depends(get_db)):
    """Executive posture report: aggregate counts, top risks, readiness with provenance metadata."""
    from app import tenants as _tenants
    findings = api_findings(db)
    services = api_services(db)
    ready = api_recovery_readiness(db)["services"]
    open_rows = [f for f in findings if str(f.get("workflow") or "open") not in ("resolved", "false_positive")]
    top = sorted(open_rows, key=lambda f: f["score"], reverse=True)[:5]
    open_wf = len(open_rows)
    is_demo = _tenants.get_tenant() == "demo"
    payload = {"report": "executive-posture", "generated_at": time.time(),
               "source": "civicshield-demo" if is_demo else "civicshield",
               "simulated": is_demo,
               "assets": db.query(Asset).filter(Asset.retired == 0).count(),
               "findings_total": len(findings), "findings_open": open_wf,
               "services": [{"service": s.name, "zone": s.zone, "population_served": s.population_served} for s in services],
               "top_risks": [{"rule_id": f["rule_id"], "asset_id": f["asset_id"], "score": f["score"],
                              "priority": f["priority"], "workflow": f.get("workflow")} for f in top],
               "recovery_readiness": [{"service": s["service"], "ready": s["ready"],
                                       "failed_criteria": s["failed_criteria"]} for s in ready],
               "limitations": "Scores are deterministic v1 model outputs, not CVSS; findings reflect collected evidence."}
    if format == "pdf":
        from app import pdf_reports
        content = pdf_reports.posture_pdf(payload)
        return Response(content=content, media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="posture-report.pdf"'})
    if format != "json":
        raise HTTPException(422, "format must be json or pdf")
    return payload


@app.get("/api/reports/threats")
def api_reports_threats(format: str = "json", db: Session = Depends(get_db)):
    """Threat exposure report (OSV.dev + curated): JSON or guarded CSV."""
    import csv
    import io
    from fastapi.responses import PlainTextResponse
    payload = _threat_exposure_payload(db)
    advisories = payload["advisories"]
    if format == "pdf":
        from app import pdf_reports
        content = pdf_reports.threats_pdf(payload)
        return Response(content=content, media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="threats-report.pdf"'})
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["advisory_id", "source", "title", "severity", "known_exploited",
                    "match", "asset_id", "asset_name", "package", "version", "fixed", "url"])
        for adv in advisories:
            for match, entries in (("confirmed", adv["confirmed"]), ("potential", adv["potential"])):
                for e in entries:
                    w.writerow([_csv_cell(adv["id"]), _csv_cell(adv.get("source", "")),
                                _csv_cell(adv["title"]), _csv_cell(adv["severity"]),
                                adv.get("known_exploited", False), match,
                                _csv_cell(e["asset_id"]), _csv_cell(e["asset_name"]),
                                _csv_cell(e["package"]), _csv_cell(e["version"]),
                                _csv_cell(adv.get("fixed", "")), _csv_cell(adv.get("url", ""))])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")
    if format != "json":
        raise HTTPException(422, "format must be json, csv or pdf")
    return {"generated_at": time.time(), "snapshot": payload["snapshot"],
            "source": payload["source"], "counts": payload["counts"],
            "advisories": advisories}


@app.get("/api/reports/{rtype}")
def api_reports(rtype: str, db: Session = Depends(get_db)):
    if rtype not in ("assessment", "recovery"):
        raise HTTPException(404, "unknown report type")
    if rtype == "assessment":
        rows = db.query(AssessmentResult).all()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["rule_id", "asset_id", "outcome", "severity"])
        for r in rows:
            w.writerow([_csv_cell(r.rule_id), _csv_cell(r.asset_id), _csv_cell(r.outcome), _csv_cell(r.severity)])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")
    from app.models.models import RecoveryRun as RR
    rows = db.query(RR).all()
    runs = []
    for r in rows:
        item = json.loads(r.result_json)
        item["run_id"] = r.id
        runs.append(item)
    return {"runs": runs}


class IndicatorIn(BaseModel):
    value: str = Field(min_length=1)
    kind: str = "domain"
    confidence: str = "medium"
    source: str = ""


@app.post("/api/threat-indicators", status_code=201)
def api_indicator_add(body: IndicatorIn, db: Session = Depends(get_db),
                      authorization: str | None = Header(default=None),
                      x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    if body.kind not in ("domain", "url", "hash", "campaign", "ip"):
        raise HTTPException(422, "kind must be domain, url, hash, campaign, or ip")
    if body.confidence not in ("low", "medium", "high"):
        raise HTTPException(422, "confidence must be low, medium, or high")
    if len(body.value) > 512 or len(body.source) > 120:
        raise HTTPException(422, "indicator value/source too long")
    if db.query(ThreatIndicator).filter(ThreatIndicator.value == body.value).first():
        raise HTTPException(409, "duplicate indicator")
    r = ThreatIndicator(**body.model_dump(), expires_at=time.time() + 90 * 86400)
    db.add(r)
    db.commit()
    return {"value": r.value}


@app.get("/api/threat-indicators")
def api_indicators(db: Session = Depends(get_db)):
    now = time.time()
    return [{"value": r.value, "kind": r.kind, "confidence": r.confidence, "source": r.source or "",
             "expired": r.expires_at < now, "expires_at": r.expires_at}
            for r in db.query(ThreatIndicator).all()]


_RATE_BUCKETS: dict = {}


def _check_rate(key: str, limit: int = 10, window: float = 60.0) -> None:
    """In-memory fixed-window rate limiter for expensive endpoints."""
    now = time.monotonic()
    count, start = _RATE_BUCKETS.get(key, (0, now))
    if now - start >= window:
        count, start = 0, now
    count += 1
    _RATE_BUCKETS[key] = (count, start)
    if count > limit:
        retry = int(window - (now - start)) + 1
        raise HTTPException(429, f"rate limit exceeded for {key}; retry in {retry}s",
                            headers={"Retry-After": str(retry)})


def _match_packages(adv, pkgs: list, aid: str, aname: str) -> tuple[list, list]:
    """Split declared packages into confirmed/potential matches for one advisory."""
    from app import vuln_intel
    confirmed, potential = [], []
    for p in pkgs:
        if not any(adv.matches_product(n) for n in (p["name"], p.get("package") or "")):
            continue
        entry = {"asset_id": aid, "asset_name": aname,
                 "package": p["name"], "version": p["version"]}
        if vuln_intel.satisfies(p["version"], adv.affected):
            confirmed.append(entry)
        else:
            potential.append(entry)
    return confirmed, potential


def _advisory_exposure(db: Session, adv) -> tuple[list, list, list]:
    """Correlate one bundled advisory with declared asset software.

    Returns (confirmed, potential, unevaluated). Confirmed = product matches
    and the declared version falls in the advisory affected range. Potential =
    product matches but no declared version can be evaluated. Unevaluated =
    the asset declares no software inventory at all.
    """
    from app import vuln_intel
    confirmed, potential, unevaluated = [], [], []
    for a in db.query(Asset).filter(Asset.retired == 0).all():
        aid, aname = str(a.id), a.name or ""
        ev = detection._evidence(a)
        pkgs = vuln_intel.normalize_software(ev)
        if not pkgs:
            unevaluated.append({"asset_id": aid, "asset_name": aname})
            continue
        if vuln_intel.osv_cache_covers(ev):
            continue  # OSV.dev is authoritative for this asset's OS/language packages
        c, p = _match_packages(adv, pkgs, aid, aname)
        confirmed.extend(c)
        potential.extend(p)
    return confirmed, potential, unevaluated


def _threat_exposure_payload(db: Session) -> dict:
    """Real advisory exposure: OSV.dev synced matches + curated CVE catalog."""
    from app import detection as _det
    from app import vuln_intel
    by_id: dict = {}
    for adv in vuln_intel._advisories():
        confirmed, potential, unevaluated = _advisory_exposure(db, adv)
        by_id[adv.id] = {
            "id": adv.id, "title": adv.title, "severity": adv.severity,
            "cvss": adv.cvss, "known_exploited": adv.known_exploited,
            "aliases": list(adv.aliases),
            "fixed": adv.fixed, "url": adv.url, "limitation": adv.limitation,
            "recommended_action": (
                f"Upgrade {adv.product} to {adv.fixed} or later following the vendor "
                f"advisory. Compensating control until patched: {adv.limitation}"),
            "confirmed": confirmed, "potential": potential,
            "unevaluated": unevaluated, "source": "curated",
        }
    assets = db.query(Asset).filter(Asset.retired == 0).all()
    for a in assets:
        ev = _det._evidence(a)
        os_name = str((ev.get("os") or {}).get("name") or a.os_name or "") if isinstance(ev.get("os"), dict) else str(a.os_name or "")
        pkgs = vuln_intel.normalize_software(ev)
        for c in vuln_intel.cached_osv_advisories(pkgs, os_name=os_name):
            aid = str(c.get("id"))
            entry = by_id.get(aid)
            if entry is None:
                entry = {
                    "id": aid, "title": c.get("title") or aid,
                    "severity": c.get("severity") or "medium",
                    "cvss": c.get("cvss") or 0,
                    "known_exploited": bool(c.get("known_exploited")),
                    "aliases": list(c.get("aliases") or []),
                    "fixed": c.get("fixed") or "vendor-fixed release",
                    "url": c.get("url") or "",
                    "limitation": c.get("limitation") or "",
                    "recommended_action": (
                        f"Update {c.get('package')} from {c.get('version')} to "
                        f"{c.get('fixed')} or later; verify the vendor advisory."),
                    "confirmed": [], "potential": [], "unevaluated": [],
                    "source": "OSV.dev",
                }
                if c.get("osv_id"):
                    entry["osv_id"] = c["osv_id"]
                by_id[aid] = entry
            else:
                if c.get("known_exploited"):
                    entry["known_exploited"] = True
                if entry.get("source") == "curated":
                    entry["source_also"] = "OSV.dev"
                if c.get("aliases"):
                    merged = list(entry.get("aliases") or [])
                    for alias in c.get("aliases") or []:
                        if alias not in merged:
                            merged.append(alias)
                    entry["aliases"] = merged
            match = {"asset_id": str(a.id), "asset_name": a.name or "",
                     "package": c.get("package") or "", "version": c.get("version") or ""}
            if match not in entry["confirmed"]:
                entry["confirmed"].append(match)
        os_label = os_name or "Windows"
        for c in vuln_intel.nvd_cached_advisories(ev):
            aid = str(c.get("id"))
            entry = by_id.get(aid)
            if entry is None:
                entry = {
                    "id": aid, "title": c.get("title") or aid,
                    "severity": c.get("severity") or "medium",
                    "cvss": c.get("cvss") or 0,
                    "known_exploited": bool(c.get("known_exploited")),
                    "fixed": c.get("fixed") or "Apply the latest Windows security updates",
                    "url": c.get("url") or "",
                    "limitation": c.get("limitation") or "",
                    "recommended_action": (
                        "Install the latest Windows cumulative security updates and verify the OS build "
                        "against the Microsoft Security Update Guide."),
                    "confirmed": [], "potential": [], "unevaluated": [],
                    "source": "NVD",
                }
                by_id[aid] = entry
            else:
                if c.get("known_exploited"):
                    entry["known_exploited"] = True
                if entry.get("source") == "curated":
                    entry.setdefault("source_also", "NVD")
            match = {"asset_id": str(a.id), "asset_name": a.name or "",
                     "package": "Windows OS", "version": os_label}
            if match not in entry["confirmed"]:
                entry["confirmed"].append(match)
    advisories = list(by_id.values())
    # EPSS exploitation-probability enrichment (FIRST.org, refreshed by feed sync).
    epss_map = vuln_intel.epss_scores()
    for entry in advisories:
        candidates = [entry.get("id")] + list(entry.get("aliases") or [])
        best = None
        for cid in candidates:
            c = str(cid or "").strip().upper()
            if not c.startswith("CVE-"):
                continue
            row = epss_map.get(c)
            if row and (best is None or float(row.get("epss") or 0) > float(best.get("epss") or 0)):
                best = {"cve": c, **row}
        if best:
            entry["epss"] = round(float(best.get("epss") or 0), 5)
            entry["epss_percentile"] = round(float(best.get("percentile") or 0), 5)
            entry["epss_date"] = str(best.get("date") or "")
            entry["epss_cve"] = best.get("cve")
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    advisories.sort(key=lambda x: (
        -(len(x["confirmed"]) > 0),
        -(len(x["confirmed"]) + len(x["potential"]) > 0),
        -int(bool(x.get("known_exploited"))),
        -float(x.get("epss") or 0),
        -sev_rank.get(str(x.get("severity", "")).lower(), 0),
        x["id"],
    ))
    affecting = [a for a in advisories if a["confirmed"] or a["potential"]]
    confirmed_assets = {m["asset_id"] for a in advisories for m in a["confirmed"]}
    potential_assets = {m["asset_id"] for a in advisories for m in a["potential"]}
    counts = {
        "total_advisories": len(advisories),
        "affecting_advisories": len(affecting),
        "crit_high_affecting": sum(1 for a in affecting if a["severity"] in ("critical", "high")),
        "kev_affecting": sum(1 for a in affecting if a.get("known_exploited")),
        "epss_scored": sum(1 for a in advisories if a.get("epss") is not None),
        "epss_ge_10pct_affecting": sum(1 for a in affecting if float(a.get("epss") or 0) >= 0.1),
        "epss_ge_40pct_affecting": sum(1 for a in affecting if float(a.get("epss") or 0) >= 0.4),
        "confirmed_assets": len(confirmed_assets),
        "potential_assets": len(potential_assets),
        "confirmed_matches": sum(len(a["confirmed"]) for a in advisories),
        "potential_matches": sum(len(a["potential"]) for a in advisories),
        "osv_advisories": sum(1 for a in advisories if a.get("source") == "OSV.dev" or a.get("source_also")),
        "nvd_advisories": sum(1 for a in advisories if a.get("source") == "NVD" or a.get("source_also") == "NVD"),
        "curated_advisories": sum(1 for a in advisories if a.get("source") == "curated"),
    }
    snap = vuln_intel.snapshot()
    return {"snapshot": snap["snapshot"], "source": "OSV.dev + NVD + curated CVE catalog + EPSS",
            "advisories": advisories, "counts": counts, "advisory_meta": snap,
            "sync": _read_sync()}


@app.get("/api/threats/exposure")
def api_threat_exposure(db: Session = Depends(get_db)):
    """Exposure of active assets to real OSV.dev + curated threat advisories."""
    return _threat_exposure_payload(db)


class ThreatAnalysisIn(BaseModel):
    advisory_id: str


@app.post("/api/threats/analysis", status_code=201)
def api_threat_analysis(body: ThreatAnalysisIn, db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None),
                        x_role: str | None = Header(default=None)):
    """AI-assisted analysis of one advisory, grounded in exposure evidence."""
    require_role("operator", role_of(authorization, x_role))
    _check_rate("threats:analysis")
    import uuid
    from app.ai import ai_service
    from app.ai.schemas import FindingContext
    from app.fixpilot_store import PlanRecord, save_plan
    wanted = (body.advisory_id or "").strip().lower()
    payload = _threat_exposure_payload(db)
    adv = next((a for a in payload["advisories"] if str(a.get("id", "")).lower() == wanted), None)
    if adv is None:
        raise HTTPException(404, "unknown advisory")
    confirmed = adv.get("confirmed") or []
    potential = adv.get("potential") or []
    unevaluated = adv.get("unevaluated") or []
    evidence = (
        [f"confirmed: {c['package']}@{c['version']} on {c['asset_name']} ({c['asset_id']})"
         for c in confirmed[:10]]
        + [f"potential: {p['package']} on {p['asset_name']} ({p['asset_id']})"
           for p in potential[:10]]
        + [f"advisory:{adv.get('source', 'unknown')}", f"fixed:{adv.get('fixed', 'unknown')}"]
    )
    if unevaluated:
        evidence.append(f"{len(unevaluated)} asset(s) have no software inventory; scope unconfirmed there")
    if not confirmed and not potential:
        evidence.append("No asset in inventory declares the affected product")
    plan = ai_service.generate_remediation(FindingContext(
        finding_id=str(adv.get("id")), rule_id=str(adv.get("id")),
        title=str(adv.get("title") or adv.get("id")),
        severity=str(adv.get("severity") or "medium"), asset_id="",
        evidence=evidence,
        service_impact=(f"Confirmed on {len(confirmed)} asset(s), "
                        f"potential on {len(potential)} asset(s).")))
    rec = save_plan(PlanRecord(id=f"plan-{uuid.uuid4().hex[:8]}",
                               finding_id=str(adv.get("id")), payload=plan.model_dump()))
    return {"plan_id": rec.id,
            "model_used": rec.payload.get("model_used", "unknown"),
            "plan": rec.payload}


@app.get("/api/assets/{asset_id}/threats")
def api_asset_threats(asset_id: int, db: Session = Depends(get_db)):
    """Advisories affecting one asset, including synced OSV.dev matches."""
    from app import vuln_intel
    a = db.query(Asset).filter(Asset.id == asset_id, Asset.retired == 0).first()
    if not a:
        raise HTTPException(404, "asset not found")
    pkgs = vuln_intel.normalize_software(detection._evidence(a))
    payload = _threat_exposure_payload(db)
    matches = []
    for adv in payload["advisories"]:
        confirmed = [x for x in adv.get("confirmed", []) if str(x.get("asset_id")) == str(a.id)]
        potential = [x for x in adv.get("potential", []) if str(x.get("asset_id")) == str(a.id)]
        if confirmed or potential:
            matches.append({
                "id": adv["id"], "title": adv["title"], "severity": adv["severity"],
                "cvss": adv.get("cvss", 0), "known_exploited": adv.get("known_exploited", False),
                "fixed": adv.get("fixed", ""), "url": adv.get("url", ""),
                "source": adv.get("source", ""), "limitation": adv.get("limitation", ""),
                "recommended_action": adv.get("recommended_action", ""),
                "confirmed": confirmed, "potential": potential,
            })
    return {"asset_id": a.id, "asset_name": a.name or "", "hostname": a.hostname or "",
            "criticality": a.criticality or "",
            "software": pkgs, "inventory_empty": not pkgs,
            "inventory_note": ("No software inventory declared for this asset; exposure "
                               "cannot be evaluated." if not pkgs else ""),
            "matches": matches}


def _sync_file() -> _Path:
    """Writable per-tenant threat-sync record."""
    from app import threat_sync
    return threat_sync.sync_file()


def _read_sync() -> dict:
    from app import threat_sync
    return threat_sync.read_sync()


def _write_sync(record: dict) -> dict:
    from app import threat_sync
    return threat_sync.write_sync(record)


@app.get("/api/threats/sync-status")
def api_threat_sync_status():
    """Feed health: last controlled sync, real OSV + KEV feed status."""
    from app import vuln_intel
    rec = _read_sync()
    snap = vuln_intel.snapshot()
    return {"last_sync": rec or None,
            "never_synced": not bool(rec),
            "bundled_snapshot": snap["snapshot"],
            "bundled_advisories": snap["count"],
            "osv_advisories": snap.get("osv_advisories", 0),
            "nvd_advisories": snap.get("nvd_advisories", 0),
            "osv_cache_entries": snap.get("osv_cache_entries", 0),
            "epss_cached": snap.get("epss_cached", 0),
            "epss_date": snap.get("epss_date", ""),
            "freshness": snap.get("freshness", {}),
            "source": snap.get("source", ""),
            "setup_note": ("Real vulnerability feeds: OSV.dev for installed OS/language packages, "
                           "NVD for Windows OS CVEs, CISA KEV for known-exploited flags, FIRST EPSS "
                           "for exploitation likelihood, plus the curated high-impact CVE catalog. "
                           "POST /api/threats/sync force-refreshes them and re-runs detection.")}


class ThreatScheduleIn(BaseModel):
    interval_hours: int = Field(ge=0, le=168)


@app.get("/api/threats/schedule")
def api_threat_schedule(db: Session = Depends(get_db)):
    from app import threat_sync
    return threat_sync.get_schedule(db)


@app.patch("/api/threats/schedule")
def api_threat_schedule_update(body: ThreatScheduleIn, db: Session = Depends(get_db),
                               authorization: str | None = Header(default=None),
                               x_role: str | None = Header(default=None)):
    from app import threat_sync
    role = role_of(authorization, x_role)
    require_role("operator", role)
    try:
        return threat_sync.update_schedule(db, role, body.interval_hours)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.post("/api/threats/sync")
def api_threat_sync(db: Session = Depends(get_db),
                    authorization: str | None = Header(default=None),
                    x_role: str | None = Header(default=None)):
    """Refresh real threat intelligence feeds and re-run detection."""
    role = role_of(authorization, x_role)
    require_role("operator", role)
    _check_rate("threats:sync", limit=5, window=300.0)
    from app import threat_sync
    return threat_sync.run_threat_sync(db, actor=role)


# ================= AI assistant (reommendations.md) =================
# Conversational, environment-grounded assistant. Deterministic intent router
# over real backend data; the live model only rephrases verified context and
# the offline template answers when the provider is unavailable. Write tools
# execute only after explicit approval and re-validated authorization.


_ASSIST_SUGGESTIONS = [
    "Give me an overview of my environment.",
    "Which assets require attention?",
    "Show me the latest critical findings.",
    "What threats affect my assets?",
    "Is recovery ready? Show the last run.",
    "What can I ask you to do?",
]


def _assist_actor(authorization, x_role) -> str:
    return role_of(authorization, x_role)


def _assist_get_conv(db: Session, cid: int, user: str) -> Conversation:
    conv = db.query(Conversation).filter(Conversation.id == cid,
                                        Conversation.user_id == user).first()
    if not conv:
        raise HTTPException(404, "conversation not found")
    return conv


def _assist_audit(db: Session, actor: str, action: str, detail: str = "") -> None:
    db.add(AuditEvent(actor=actor, action=action, detail=detail[:2000]))
    db.commit()


def _assist_msg(db: Session, cid: int, role: str, content: str, meta: dict | None = None) -> ChatMessage:
    m = ChatMessage(conversation_id=cid, role=role, content=content,
                    meta_json=json.dumps(meta or {}))
    db.add(m)
    conv = db.query(Conversation).filter(Conversation.id == cid).first()
    if conv:
        conv.updated_at = time.time()
    db.commit()
    db.refresh(m)
    return m


def _assist_last_asset(db: Session, conv: Conversation) -> int | None:
    try:
        return (json.loads(conv.summary or "{}") or {}).get("last_asset_id")
    except (ValueError, AttributeError):
        return None


def _assist_remember_asset(db: Session, conv: Conversation, aid: int) -> None:
    try:
        data = json.loads(conv.summary or "{}") or {}
    except ValueError:
        data = {}
    data["last_asset_id"] = aid
    conv.summary = json.dumps(data)
    db.commit()


def _assist_resolve_asset(db: Session, ref: str):
    """Resolve an asset reference to (asset, candidates). Never guesses."""
    ref = (ref or "").strip().strip("#")
    if not ref:
        return None, []
    if ref.isdigit():
        a = db.query(Asset).filter(Asset.id == int(ref), Asset.retired == 0).first()
        return (a, []) if a else (None, [])
    lowered = ref.lower()
    exact = db.query(Asset).filter(Asset.retired == 0).all()
    hosts = [a for a in exact if (a.hostname or "").lower() == lowered
             or (a.name or "").lower() == lowered]
    if len(hosts) == 1:
        return hosts[0], []
    if len(hosts) > 1:
        return None, hosts
    partial = [a for a in exact if lowered in (a.hostname or "").lower()
               or lowered in (a.name or "").lower()]
    if len(partial) == 1:
        return partial[0], []
    return None, partial


def _assist_asset_label(db: Session, aid) -> str:
    """Human reference for an asset id: hostname first, then name, then #id."""
    try:
        a = db.query(Asset).filter(Asset.id == int(str(aid))).first()
    except (TypeError, ValueError):
        return f"#{aid}"
    if not a:
        return f"#{aid}"
    return a.hostname or a.name or f"#{aid}"


def _assist_open_findings(db: Session):
    return (db.query(Finding)
            .filter(~Finding.workflow.in_(("resolved", "false_positive")))
            .order_by(Finding.id).all())


# ---- read tools (viewer and above, execute immediately) ---------------------

def _tool_environment_overview(db: Session, args: dict) -> dict:
    assets = db.query(Asset).filter(Asset.retired == 0).all()
    findings = _assist_open_findings(db)
    crit = [f for f in findings if str(f.severity).lower() in ("critical", "high")]
    incidents = db.query(Incident).all()
    active_inc = [i for i in incidents if str(getattr(i, "status", "open")).lower() != "closed"]
    from app import vuln_intel
    confirmed = potential = 0
    for adv in vuln_intel._advisories():
        c, p, _u = _advisory_exposure(db, adv)
        confirmed += len(c)
        potential += len(p)
    degraded = [a for a in assets if str(a.status).lower() != "operational"]
    snap = vuln_intel.snapshot()
    rec = _read_sync()
    try:
        from app.aidr import service as _aidr
        aidr_counts = _aidr.overview(db).get("counts", {})
    except Exception:
        aidr_counts = {}
    return {
        "assets": len(assets), "degraded_assets": [a.name or a.hostname for a in degraded[:10]],
        "open_findings": len(findings), "critical_high": len(crit),
        "incidents": len(incidents), "active_incidents": len(active_inc),
        "confirmed_exposure": confirmed, "potential_exposure": potential,
        "advisories": len(vuln_intel._advisories()),
        "threat_intel": {
            "osv_advisories": snap.get("osv_advisories", 0),
            "nvd_advisories": snap.get("nvd_advisories", 0),
            "epss_cached": snap.get("epss_cached", 0), "epss_date": snap.get("epss_date", ""),
            "last_sync": rec or None,
            "freshness": snap.get("freshness", {}),
        },
        "aidr": aidr_counts,
    }


def _tool_search_assets(db: Session, args: dict) -> dict:
    q = str(args.get("query", "")).strip().lower()
    if not q:
        raise ValueError("query is required")
    assets = db.query(Asset).filter(Asset.retired == 0).all()
    hits = [a for a in assets if q in (a.name or "").lower()
            or q in (a.hostname or "").lower() or q in (a.kind or "").lower()
            or q in (a.zone or "").lower()
            or q in (a.os_name or "").lower()][:20]
    return {"matches": [{"id": a.id, "name": a.name, "hostname": a.hostname,
                         "kind": a.kind, "status": a.status,
                         "criticality": a.criticality,
                         "os_name": a.os_name or ""} for a in hits]}


def _assist_os_status(asset, ev: dict) -> dict:
    """Deterministic OS/patch posture from inventory evidence. No guessing."""
    from datetime import datetime, timezone
    os_ev = (ev.get("os") or {}) if isinstance(ev, dict) else {}
    os_name = str(asset.os_name or os_ev.get("name") or "").strip() or "unknown"
    supported = os_ev.get("supported")  # True|False|None(unknown)
    patch = (ev.get("patch") or {}) if isinstance(ev, dict) else {}
    overdue_days = None
    try:
        last = str(patch.get("last_applied") or "")
        max_age = int(patch.get("max_age_days") or 0)
        if last and max_age > 0:
            dt = datetime.fromisoformat(last.replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - dt).days
            overdue_days = max(0, age - max_age)
    except (ValueError, TypeError):
        overdue_days = None
    return {"os_name": os_name, "supported": supported,
            "patch_overdue_days": overdue_days}


def _tool_asset_details(db: Session, args: dict) -> dict:
    asset, candidates = _assist_resolve_asset(db, str(args.get("ref", "")))
    if asset is None:
        return {"asset": None,
                "candidates": [{"id": a.id, "name": a.name, "hostname": a.hostname}
                               for a in candidates[:8]]}
    ev = detection._evidence(asset)
    findings = (db.query(Finding).filter(Finding.asset_id == str(asset.id)).all())
    rels = (db.query(AssetRelationship)
            .filter((AssetRelationship.source_id == str(asset.id))
                    | (AssetRelationship.target_id == str(asset.id))).all())
    os_status = _assist_os_status(asset, ev if isinstance(ev, dict) else {})
    ep = (ev.get("endpoint") or {}) if isinstance(ev, dict) else {}
    bk = (ev.get("backup") or {}) if isinstance(ev, dict) else {}
    return {"asset": {"id": asset.id, "name": asset.name, "hostname": asset.hostname,
                      "kind": asset.kind, "zone": asset.zone, "status": asset.status,
                      "owner": asset.owner, "criticality": asset.criticality,
                      "os": (ev.get("os") or {}) if isinstance(ev, dict) else {}},
            "os_status": os_status,
            "endpoint": {"edr": ep.get("edr_installed"),
                         "monitoring_coverage": ep.get("monitoring_coverage")},
            "backup": {"required": bool(bk.get("backups_required")),
                       "target": bk.get("backup_target") or "",
                       "immutable": bool(bk.get("immutable_backup"))},
            "open_findings": [{"id": f.id, "rule_id": f.rule_id, "severity": f.severity,
                               "detail": (f.detail or "")[:300]} for f in findings
                              if f.workflow not in ("resolved", "false_positive")][:10],
            "relationships": len(rels)}


def _tool_list_findings(db: Session, args: dict) -> dict:
    sev = str(args.get("severity", "")).strip().lower()
    asset_ref = str(args.get("asset", "")).strip()
    findings = _assist_open_findings(db)
    if sev:
        findings = [f for f in findings if str(f.severity).lower() == sev]
    if asset_ref:
        asset, _c = _assist_resolve_asset(db, asset_ref)
        if asset is None:
            raise ValueError(f"unknown asset '{asset_ref}'")
        findings = [f for f in findings if str(f.asset_id) == str(asset.id)]
    out = [{"id": f.id, "rule_id": f.rule_id, "severity": f.severity,
            "asset_id": f.asset_id, "detail": (f.detail or "")[:240]}
           for f in findings[:25]]
    return {"count": len(findings), "findings": out}


def _tool_list_incidents(db: Session, args: dict) -> dict:
    items = db.query(Incident).order_by(Incident.id.desc()).limit(20).all()
    hosts_map = _incident_hosts_for(db, [i.id for i in items])
    return {"incidents": [{"id": i.id, "title": i.title, "severity": i.severity,
                           "status": getattr(i, "status", "open"),
                           "commander": getattr(i, "commander", ""),
                           "source": getattr(i, "source", ""),
                           "ai_status": getattr(i, "ai_status", ""),
                           "ai_severity": getattr(i, "ai_severity", ""),
                           "affected_hosts": hosts_map.get(i.id, []),
                           "event_count": int(getattr(i, "event_count", 0) or 0)} for i in items]}


def _loads_json(raw: Any, default: Any = None) -> Any:
    try:
        value = json.loads(raw) if raw else default
        return value if value is not None else default
    except (ValueError, TypeError):
        return default


def _tool_incident_details(db: Session, args: dict) -> dict:
    try:
        iid = int(str(args.get("id", "")).strip().strip("#"))
    except ValueError:
        raise ValueError("incident id must be a number")
    i = db.query(Incident).filter(Incident.id == iid).first()
    if not i:
        raise ValueError(f"incident {iid} not found")
    events = db.query(IncidentEvent).filter(IncidentEvent.incident_id == iid).all()
    from app.aidr.models import AiDRReview, ResponseAction, SecurityEvent
    ai_events = (db.query(SecurityEvent).filter(SecurityEvent.incident_id == iid)
                 .order_by(SecurityEvent.ts.desc()).limit(10).all())
    total_ai_events = (db.query(func.count(SecurityEvent.id))
                       .filter(SecurityEvent.incident_id == iid).scalar() or 0)
    reviews = (db.query(AiDRReview).filter(AiDRReview.incident_id == iid)
               .order_by(AiDRReview.id.desc()).limit(2).all())
    actions = (db.query(ResponseAction).filter(ResponseAction.incident_id == iid)
               .order_by(ResponseAction.id.desc()).limit(10).all())
    return {"incident": {"id": i.id, "title": i.title, "severity": i.severity,
                         "status": getattr(i, "status", "open"),
                         "commander": getattr(i, "commander", ""),
                         "source": getattr(i, "source", ""),
                         "ai_status": getattr(i, "ai_status", ""),
                         "ai_summary": getattr(i, "ai_summary", ""),
                         "ai_severity": getattr(i, "ai_severity", ""),
                         "affected_hosts": _incident_hosts_for(db, [iid]).get(iid, [])},
            "events": len(events),
            "recent": [{"kind": e.kind, "detail": (e.detail or "")[:200]} for e in events[-5:]],
            "security_events": int(total_ai_events),
            "security_event_sample": [
                {"ts": e.ts, "severity": e.severity, "source": e.source, "action": e.action,
                 "hostname": e.hostname, "message": (e.message or "")[:180]} for e in ai_events[:5]],
            "ai_reviews": [
                {"model": r.model, "severity": r.severity, "confidence": r.confidence,
                 "summary": (r.summary or "")[:600],
                 "mitre_techniques": (lambda raw: raw if isinstance(raw, list) else [])(_loads_json(r.mitre_json, [])),
                 "next_steps": (lambda raw: raw if isinstance(raw, list) else [])(_loads_json(r.next_steps_json, [])),
                 "recommended_actions": (lambda raw: raw if isinstance(raw, list) else [])(_loads_json(r.actions_json, []))} for r in reviews],
            "actions": [
                {"id": a.id, "action_type": a.action_type, "target": a.target,
                 "status": a.status, "mode": a.mode} for a in actions]}


def _tool_recovery_status(db: Session, args: dict) -> dict:
    from app.models.models import RecoveryRun as RR
    runs = db.query(RR).order_by(RR.id.desc()).limit(1).all()
    last = None
    if runs:
        res = json.loads(runs[0].result_json)
        m = res.get("metrics", {})
        last = {"run_id": runs[0].id, "scenario": res.get("scenario", {}).get("id"),
                "steps_success": m.get("steps_success"), "steps_failed": m.get("steps_failed"),
                "rto_met": m.get("rto_met")}
    ready = review.service_readiness(db)
    ok = [s for s in ready if s.get("ready")]
    return {"services_ready": f"{len(ok)}/{len(ready)}",
            "not_ready": [s.get("service") for s in ready if not s.get("ready")][:8],
            "last_run": last}


def _tool_threats_summary(db: Session, args: dict) -> dict:
    """Real exposure summary from OSV.dev + NVD + curated + KEV + FIRST EPSS."""
    payload = _threat_exposure_payload(db)
    counts = payload.get("counts", {})
    advs = [a for a in payload.get("advisories", []) if a.get("confirmed") or a.get("potential")]
    rows = []
    for a in advs[:12]:
        assets = []
        for m in (a.get("confirmed") or [])[:4]:
            assets.append(m.get("asset_name") or (f"asset #{m.get('asset_id')}" if m.get("asset_id") else ""))
        rows.append({
            "id": a.get("id"), "title": (a.get("title") or "")[:160],
            "severity": a.get("severity"), "known_exploited": bool(a.get("known_exploited")),
            "epss": a.get("epss"), "epss_percentile": a.get("epss_percentile"),
            "epss_date": a.get("epss_date"), "source": a.get("source"),
            "fixed": (a.get("fixed") or "")[:120],
            "confirmed": len(a.get("confirmed") or []),
            "potential": len(a.get("potential") or []),
            "assets": [x for x in assets if x],
        })
    epss_sorted = sorted(advs, key=lambda a: -float(a.get("epss") or 0))[:10]
    epss_rows = []
    for a in epss_sorted:
        if a.get("epss") is None:
            continue
        assets = [m.get("asset_name") or f"asset #{m.get('asset_id')}" for m in (a.get("confirmed") or [])[:3]]
        epss_rows.append({
            "id": a.get("id"), "title": (a.get("title") or "")[:160],
            "severity": a.get("severity"), "known_exploited": bool(a.get("known_exploited")),
            "epss": a.get("epss"), "epss_percentile": a.get("epss_percentile"),
            "epss_date": a.get("epss_date"), "source": a.get("source"),
            "fixed": (a.get("fixed") or "")[:120], "confirmed": len(a.get("confirmed") or []),
            "assets": [x for x in assets if x],
        })
    snap = payload.get("advisory_meta", {})
    return {"affecting_environment": len(advs), "counts": counts, "top": rows,
            "top_epss": epss_rows,
            "feed": {"sync": payload.get("sync") or {}, "freshness": snap.get("freshness", {}),
                     "epss_cached": snap.get("epss_cached", 0), "epss_date": snap.get("epss_date", "")}}


def _tool_threat_feed_status(db: Session, args: dict) -> dict:
    from app import vuln_intel, threat_sync
    snap = vuln_intel.snapshot()
    rec = _read_sync()
    sched = threat_sync.get_schedule(db)
    return {
        "last_sync": rec or None,
        "schedule": {"interval_hours": sched.get("interval_hours"),
                     "enabled": sched.get("enabled"), "next_due_at": sched.get("next_due_at")},
        "freshness": snap.get("freshness", {}),
        "counts": {"osv_advisories": snap.get("osv_advisories", 0),
                   "nvd_advisories": snap.get("nvd_advisories", 0),
                   "epss_cached": snap.get("epss_cached", 0),
                   "epss_date": snap.get("epss_date", ""),
                   "kev_catalog": (rec or {}).get("kev_catalog", ""),
                   "kev_count": (rec or {}).get("kev_count", 0)},
        "source": snap.get("source", ""),
    }


def _tool_aidr_overview(db: Session, args: dict) -> dict:
    from app.aidr import service as aidr_service
    ov = aidr_service.overview(db)
    return {"counts": ov.get("counts", {}), "settings": ov.get("settings", {}),
            "recent_events": [{k: e.get(k) for k in ("id", "ts", "severity", "source", "category", "action", "hostname", "message")}
                              for e in (ov.get("recent_events") or [])[:6]],
            "recent_incidents": [{k: i.get(k) for k in ("id", "title", "severity", "status", "ai_status", "affected_hosts")}
                                 for i in (ov.get("recent_incidents") or [])[:5]],
            "pending_actions": [{k: a.get(k) for k in ("id", "action_type", "target", "status", "mode", "agent_id")}
                                for a in (ov.get("pending_actions") or [])[:6]]}


def _tool_security_events(db: Session, args: dict) -> dict:
    from app.aidr import service as aidr_service
    limit = min(max(int(args.get("limit") or 20), 1), 50)
    filters: dict = {"limit": limit, "hours": args.get("hours") or "24"}
    for key in ("severity", "category", "source", "q"):
        if args.get(key):
            filters[key] = str(args.get(key))
    asset_ref = str(args.get("asset") or "").strip()
    if asset_ref:
        asset, _c = _assist_resolve_asset(db, asset_ref)
        if asset is None:
            raise ValueError(f"unknown asset '{asset_ref}'")
        filters["asset_id"] = str(asset.id)
    d = aidr_service.list_events(db, **filters)
    return {"total": d.get("total", 0), "returned": len(d.get("items", [])),
            "facets": d.get("facets", {}),
            "events": [{k: e.get(k) for k in ("id", "ts", "severity", "source", "category", "action",
                                              "hostname", "asset_id", "username", "src_ip", "process",
                                              "file_path", "rule_name", "message", "incident_id")}
                       for e in d.get("items", [])]}


def _tool_firewall_status(db: Session, args: dict) -> dict:
    from app.aidr import service as aidr_service
    fw = aidr_service.firewall_overview(db)
    needle = str(args.get("host") or args.get("asset") or "").strip().lower()
    hosts = []
    for h in fw.get("hosts", []):
        labels = f"{h.get('hostname', '')} {h.get('asset_name', '')} {h.get('agent_name', '')}".lower()
        if needle and needle not in labels:
            continue
        snap = h.get("snapshot") or {}
        ports = set()
        for r in (snap.get("rules") or []):
            direction = str(r.get("direction") or "").lower()
            action = str(r.get("action") or "").lower()
            port = str(r.get("port") or "").strip()
            chain = str(r.get("chain") or "").upper()
            raw = str(r.get("rule") or "")
            if direction == "inbound" and action == "allow" and port and port.lower() != "any":
                ports.add(port)
            elif not direction and chain == "INPUT":
                if "-j ACCEPT" in raw or "-j DROP" not in raw:
                    mm = re.search(r"--dport\s+(\S+)", raw)
                    if mm:
                        ports.add(mm.group(1))
        hosts.append({
            "hostname": h.get("hostname") or h.get("agent_name") or h.get("agent_id"),
            "asset_name": h.get("asset_name", ""), "online": h.get("online"),
            "engine": snap.get("engine", ""), "supported": snap.get("supported"),
            "rule_count": snap.get("rule_count", 0), "policy": snap.get("policy", {}),
            "inbound_allow_ports": sorted(ports),
            "managed_rules": [{k: r.get(k) for k in ("name", "action", "direction", "protocol", "port", "remote")}
                              for r in (h.get("managed_rules") or [])],
            "pending_actions": [{k: a.get(k) for k in ("id", "action_type", "target", "status")}
                                for a in (h.get("pending_actions") or [])],
        })
    return {"hosts": hosts}


def _tool_response_actions(db: Session, args: dict) -> dict:
    from app.aidr import service as aidr_service
    rows = aidr_service.list_actions(db, status=str(args.get("status") or ""),
                                     limit=int(args.get("limit") or 15))
    return {"actions": [{k: a.get(k) for k in ("id", "incident_id", "action_type", "target", "status",
                                               "mode", "agent_id", "asset_id", "reason", "job_id")}
                        for a in rows]}


def _tool_yara_rules(db: Session, args: dict) -> dict:
    from app.aidr.models import YaraRule
    rows = db.query(YaraRule).order_by(YaraRule.builtin.desc(), YaraRule.name.asc()).all()
    return {"rules": [{"id": r.id, "name": r.name, "severity": r.severity,
                       "enabled": bool(r.enabled), "builtin": bool(r.builtin),
                       "match_count": int(r.match_count or 0),
                       "last_matched_at": float(r.last_matched_at or 0)} for r in rows]}


_ASSIST_READ_TOOLS = {
    "environment_overview": {"level": 1, "confirm": False,
                             "description": "Counts of assets, findings, incidents, AiDR activity and threat exposure."},
    "search_assets": {"level": 1, "confirm": False,
                      "description": "Find assets by name, hostname, kind or zone."},
    "asset_details": {"level": 1, "confirm": False,
                      "description": "Full details, open findings and relationship count for one asset."},
    "list_findings": {"level": 1, "confirm": False,
                      "description": "Open findings, filterable by severity and asset."},
    "list_incidents": {"level": 1, "confirm": False,
                       "description": "Recent incidents with status, AI triage state and affected hosts."},
    "incident_details": {"level": 1, "confirm": False,
                         "description": "One incident with events, AiDR telemetry, AI reviews and response actions."},
    "recovery_status": {"level": 1, "confirm": False,
                        "description": "Recovery readiness and the last simulation run."},
    "threats_summary": {"level": 1, "confirm": False,
                        "description": "Live OSV/NVD/curated advisories affecting this environment, ranked by KEV and EPSS."},
    "threat_feed_status": {"level": 1, "confirm": False,
                           "description": "Threat feed freshness: OSV/NVD/EPSS cache age, last sync, schedule and KEV catalog."},
    "aidr_overview": {"level": 1, "confirm": False,
                      "description": "AiDR SIEM/XDR counters, recent events, incidents and pending response actions."},
    "list_security_events": {"level": 1, "confirm": False,
                             "description": "Recent security events/logs filterable by severity, category, source, hours and asset."},
    "firewall_status": {"level": 1, "confirm": False,
                        "description": "Host firewall snapshot, managed rules, pending firewall actions and exposed inbound ports."},
    "list_response_actions": {"level": 1, "confirm": False,
                              "description": "Recent XDR response actions with status and targets."},
    "list_yara_rules": {"level": 1, "confirm": False,
                        "description": "YARA detection rules with enabled state and match counts."},
}

_ASSIST_READ_FNS = {
    "environment_overview": _tool_environment_overview,
    "search_assets": _tool_search_assets,
    "asset_details": _tool_asset_details,
    "list_findings": _tool_list_findings,
    "list_incidents": _tool_list_incidents,
    "incident_details": _tool_incident_details,
    "recovery_status": _tool_recovery_status,
    "threats_summary": _tool_threats_summary,
    "threat_feed_status": _tool_threat_feed_status,
    "aidr_overview": _tool_aidr_overview,
    "list_security_events": _tool_security_events,
    "firewall_status": _tool_firewall_status,
    "list_response_actions": _tool_response_actions,
    "list_yara_rules": _tool_yara_rules,
}


# ---- write tools (operator+, always confirmed, executed on approval) --------

def _wtool_create_incident(db: Session, actor: str, args: dict) -> dict:
    title = str(args.get("title", "")).strip()
    if not title:
        raise ValueError("title is required")
    severity = str(args.get("severity", "medium")).strip().lower()
    if severity not in ("critical", "high", "medium", "low"):
        raise ValueError("severity must be critical, high, medium or low")
    row = Incident(title=title[:200], severity=severity)
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"incident_id": row.id, "title": row.title, "severity": row.severity}


def _wtool_propose_plan(db: Session, actor: str, args: dict) -> dict:
    try:
        fid = int(str(args.get("finding_id", "")).strip().strip("#"))
    except ValueError:
        raise ValueError("finding_id must be a number")
    f = db.query(Finding).filter(Finding.id == fid).first()
    if not f:
        raise ValueError(f"finding {fid} not found")
    from app.fixpilot_router import ProposeRequest
    from app.fixpilot_router import propose as _propose
    rec = _propose(ProposeRequest(
        finding_id=str(f.id), rule_id=f.rule_id or "UNKNOWN", title=f.rule_id or "",
        severity=f.severity or "unknown", asset_id=str(f.asset_id or ""),
        evidence=[f.detail] if f.detail else []), x_role=actor)
    return {"plan_id": rec.id, "finding_id": f.id, "status": rec.status}


def _wtool_assign_task(db: Session, actor: str, args: dict) -> dict:
    pid = str(args.get("plan_id", "")).strip()
    owner = str(args.get("owner", "")).strip()
    if not pid or not owner:
        raise ValueError("plan_id and owner are required")
    from app.fixpilot_router import TaskRequest
    from app.fixpilot_router import set_task as _set_task
    rec = _set_task(pid, TaskRequest(owner=owner,
                                    due_date=str(args.get("due_date", "")).strip(),
                                    note=str(args.get("note", "")).strip(),
                                    actor=actor), x_role=actor)
    if rec is None:
        raise ValueError(f"plan {pid} not found")
    return {"plan_id": rec.id, "owner": owner}


def _wtool_run_assessment(db: Session, actor: str, args: dict) -> dict:
    result = detection.run_detection(db, scope="all", actor=actor)
    return {"run_id": result.get("run_id"), "assets": result.get("assets"),
            "fail": result.get("fail"), "vulnerabilities": result.get("vulnerabilities")}


def _wtool_run_recovery(db: Session, actor: str, args: dict) -> dict:
    sid = str(args.get("scenario_id", "")).strip()
    if sid not in SCENARIO_DEFS:
        raise ValueError(f"unknown scenario '{sid}'")
    res = api_recovery_run(ScenarioIn(scenario_id=sid), db)
    m = res.get("metrics", {})
    return {"run_id": res.get("run_id"), "scenario": sid,
            "steps_success": m.get("steps_success"), "steps_failed": m.get("steps_failed")}


def _wtool_refresh_threats(db: Session, actor: str, args: dict) -> dict:
    from app import threat_sync
    rec = threat_sync.run_threat_sync(db, actor=actor, force=True)
    return {k: rec.get(k) for k in ("ok", "packages_queried", "osv_advisories", "nvd_advisories",
                                    "kev_catalog", "kev_count", "epss_cached", "epss_date",
                                    "epss_matched", "vulnerability_findings", "warnings")}


def _wtool_collect_events(db: Session, actor: str, args: dict) -> dict:
    from app.aidr import service as aidr_service
    asset_id = ""
    if args.get("asset"):
        asset, _c = _assist_resolve_asset(db, str(args.get("asset")))
        if asset is None:
            raise ValueError(f"unknown asset '{args.get('asset')}'")
        asset_id = str(asset.id)
    res = aidr_service.collect_now(db, actor, asset_id=asset_id, limit=150)
    return {"queued": len(res.get("queued", [])),
            "agents": [q.get("agent_id") for q in res.get("queued", [])],
            "skipped": res.get("skipped", [])}


def _wtool_run_yara_scan(db: Session, actor: str, args: dict) -> dict:
    from app.aidr import service as aidr_service
    asset_ref = str(args.get("asset") or "").strip()
    if not asset_ref:
        raise ValueError("asset is required")
    asset, _c = _assist_resolve_asset(db, asset_ref)
    if asset is None:
        raise ValueError(f"unknown asset '{asset_ref}'")
    paths = args.get("paths") or None
    if isinstance(paths, str):
        paths = [p.strip() for p in paths.split(",") if p.strip()]
    return aidr_service.scan_yara(db, actor, asset_id=str(asset.id), paths=paths, max_files=1000)


def _wtool_review_incident(db: Session, actor: str, args: dict) -> dict:
    from app.aidr import service as aidr_service
    try:
        iid = int(str(args.get("incident_id") or args.get("id") or "").strip().strip("#"))
    except ValueError:
        raise ValueError("incident_id must be a number")
    res = aidr_service.review_incident(db, iid, actor=actor, trigger="manual")
    rev = res.get("review") or {}
    return {"incident_id": iid, "model": rev.get("model"), "severity": rev.get("severity"),
            "confidence": rev.get("confidence"), "summary": (rev.get("summary") or "")[:500],
            "recommended_actions": rev.get("recommended_actions") or [],
            "created_actions": len(res.get("created_actions") or [])}


def _wtool_block_ip(db: Session, actor: str, args: dict) -> dict:
    from app.aidr import service as aidr_service
    target = str(args.get("ip") or "").strip()
    if not target:
        raise ValueError("ip is required")
    asset_ref = str(args.get("asset") or "").strip()
    if not asset_ref:
        raise ValueError("asset is required")
    asset, _c = _assist_resolve_asset(db, asset_ref)
    if asset is None:
        raise ValueError(f"unknown asset '{asset_ref}'")
    row = aidr_service.create_response_action(
        db, actor, action_type="block_ip", target=target, asset_id=str(asset.id),
        reason=str(args.get("reason") or "Requested via AI Assistant"), mode="manual",
        auto_approve=False)
    return {"action_id": row.id, "action_type": row.action_type, "target": row.target,
            "status": row.status, "agent_id": row.agent_id}


_ASSIST_WRITE_TOOLS = {
    "create_incident": {"level": 2, "confirm": True, "min_role": "operator",
                        "description": "Open a new incident with title and severity.",
                        "impact": "Adds one incident record; nothing else changes."},
    "propose_plan": {"level": 2, "confirm": True, "min_role": "operator",
                     "description": "Draft a FixPilot remediation plan for an open finding.",
                     "impact": "Creates a draft plan in proposed status; no execution."},
    "assign_task": {"level": 2, "confirm": True, "min_role": "operator",
                    "description": "Assign a remediation plan to an owner with optional due date.",
                    "impact": "Updates plan task metadata; lifecycle status unchanged."},
    "run_assessment": {"level": 3, "confirm": True, "min_role": "operator",
                       "description": "Run a full detection assessment across all assets.",
                       "impact": "Creates a new assessment run and findings; read-only against assets."},
    "run_recovery": {"level": 3, "confirm": True, "min_role": "operator",
                     "description": "Run a recovery simulation scenario.",
                     "impact": "Simulated only; never touches production systems."},
    "refresh_threat_feeds": {"level": 2, "confirm": True, "min_role": "operator",
                             "description": "Force-refresh OSV.dev, NVD, CISA KEV and FIRST EPSS and re-run detection.",
                             "impact": "Refreshes threat caches and re-runs detection; no asset changes. May take ~2 minutes."},
    "collect_security_events": {"level": 2, "confirm": True, "min_role": "operator",
                                "description": "Queue AiDR security log collection on an asset (or all online agents).",
                                "impact": "Queues a read-only COLLECT_SECURITY_EVENTS job on the agent(s)."},
    "run_yara_scan": {"level": 2, "confirm": True, "min_role": "operator",
                      "description": "Run enabled YARA rules against bounded paths on one asset.",
                      "impact": "Queues a read-only YARA_SCAN job on the agent; matches create events/incidents."},
    "review_incident": {"level": 2, "confirm": True, "min_role": "operator",
                        "description": "Run AI triage on an incident.",
                        "impact": "Adds an AI review and may propose response actions; actions stay pending approval unless auto-block is enabled."},
    "block_ip": {"level": 3, "confirm": True, "min_role": "operator",
                 "description": "Create a pending AiDR host IP block action for an asset.",
                 "impact": "Creates a pending firewall block action; it still requires operator approval in AiDR before execution."},
}

_ASSIST_WRITE_FNS = {
    "create_incident": _wtool_create_incident,
    "propose_plan": _wtool_propose_plan,
    "assign_task": _wtool_assign_task,
    "run_assessment": _wtool_run_assessment,
    "run_recovery": _wtool_run_recovery,
    "refresh_threat_feeds": _wtool_refresh_threats,
    "collect_security_events": _wtool_collect_events,
    "run_yara_scan": _wtool_run_yara_scan,
    "review_incident": _wtool_review_incident,
    "block_ip": _wtool_block_ip,
}


def _assist_run_read_tool(db: Session, tool_id: str, args: dict) -> dict:
    fn = _ASSIST_READ_FNS.get(tool_id)
    if not fn:
        raise ValueError(f"unknown tool '{tool_id}'")
    return fn(db, args or {})


def _assist_execute_write(db: Session, actor: str, task: AITask) -> dict:
    """Execute an approved write tool. Re-checks role immediately before acting."""
    spec = _ASSIST_WRITE_TOOLS.get(task.task_type)
    if not spec:
        raise ValueError(f"unknown task type '{task.task_type}'")
    require_role(spec["min_role"], actor)
    args = json.loads(task.target_json or "{}")
    return _ASSIST_WRITE_FNS[task.task_type](db, actor, args)


# ---- deterministic intent router --------------------------------------------

def _assist_find_asset_ref(db: Session, low: str) -> str | None:
    m = re.search(r"(?:asset|host|server|machine)\s+#?([A-Za-z0-9_.\-]+)", low)
    if m and m.group(1).lower() not in ("health", "status", "list", "all", "details", "ids", "names"):
        return m.group(1)
    for a in db.query(Asset).filter(Asset.retired == 0).all():
        for cand in (a.hostname, a.name):
            cand_s = str(cand or "").strip().lower()
            if len(cand_s) >= 3 and re.search(r"(?<![a-z0-9])" + re.escape(cand_s) + r"(?![a-z0-9])", low):
                return str(a.id)
    return None


def _assist_route(db: Session, conv: Conversation, text: str) -> dict:
    """Route a message to an answer and optional task proposal.

    Returns {kind, answer, refs, task?: {type, args, summary, impact}}.
    Never invents data: every entity is resolved against the database first.
    """
    t = (text or "").strip()
    low = t.lower()
    if not t:
        return {"kind": "answer",
                "answer": "Tell me what to look into — for example: 'overview', "
                          "'which assets need attention', or 'critical findings'.",
                "refs": {}}

    if re.search(r"\b(what can you (do|help)|capabilit|help\b|how do (you|this) work)", low):
        lines = ["I can query this environment and, with your approval, act on it.",
                 "", "Read (no confirmation needed):"]
        for tid, spec in _ASSIST_READ_TOOLS.items():
            lines.append(f"- {tid}: {spec['description']}")
        lines.append("")
        lines.append("Write (I always ask first, then you approve in chat):")
        for tid, spec in _ASSIST_WRITE_TOOLS.items():
            lines.append(f"- {tid} (level {spec['level']}): {spec['description']}")
        lines += ["", "I can also explain attack paths ('explain attack paths', "
                  "'attack path from asset #12 to asset #5'), change proposals "
                  "('list proposals', 'explain proposal #3'), outdated operating "
                  "systems ('which devices run outdated OS?'), CVE context with "
                  "live NVD/CISA lookup ('tell me about CVE-2024-1234'), and "
                  "recommend defensive tooling, open-source or paid "
                  "('recommend tools to reduce exposure').",
                  "", "Try: 'overview', 'asset app01', 'critical findings', "
                  "'run assessment', or 'create incident titled X'."]
        return {"kind": "answer", "answer": "\n".join(lines), "refs": {}}

    m = re.search(r"create (?:an? )?incident(?: titled | called | for |:)?(.+?)(?: severity (\w+))?\s*$", low)
    if m and ("incident" in low):
        title = (m.group(1) or "").strip().strip("\"'") or t
        sev = (m.group(2) or "medium").lower()
        if sev not in ("critical", "high", "medium", "low"):
            sev = "medium"
        return {"kind": "propose",
                "answer": f"I'll open incident '{title}' with severity {sev}. Approve to create it.",
                "refs": {},
                "task": {"type": "create_incident",
                         "args": {"title": title[:200], "severity": sev},
                         "summary": f"Create incident '{title}' ({sev})",
                         "impact": _ASSIST_WRITE_TOOLS["create_incident"]["impact"]}}

    if (re.search(r"\brun\b.{0,30}\b(assessment|assess|scan)\b", low)
            and "incident" not in low and "yara" not in low
            and not re.search(r"threat|feed|osv|nvd|kev|epss|cve", low)):
        return {"kind": "propose",
                "answer": "I'll run a full detection assessment across all assets. Approve to start it.",
                "refs": {},
                "task": {"type": "run_assessment", "args": {},
                         "summary": "Run full detection assessment",
                         "impact": _ASSIST_WRITE_TOOLS["run_assessment"]["impact"]}}

    m = re.search(r"run (?:scenario|simulation|recovery)\s+([a-z0-9\-]+)", low)
    if m or ("run" in low and "scenario" in low):
        sid = (m.group(1) if m else "").strip()
        if sid in SCENARIO_DEFS:
            spec = SCENARIO_DEFS[sid]
            return {"kind": "propose",
                    "answer": f"I'll run the '{spec['name']}' simulation. Approve to start it.",
                    "refs": {},
                    "task": {"type": "run_recovery", "args": {"scenario_id": sid},
                             "summary": f"Run recovery scenario '{sid}'",
                             "impact": _ASSIST_WRITE_TOOLS["run_recovery"]["impact"]}}
        known = ", ".join(sorted(SCENARIO_DEFS))
        return {"kind": "answer",
                "answer": f"Which scenario? Available: {known}. For example: 'run scenario gateway-loss'.",
                "refs": {}}

    m = re.search(r"(?:propose|generate|draft|create).{0,50}plan.{0,50}finding\s*#?(\d+)", low)
    if not m:
        m = re.search(r"plan for finding\s*#?(\d+)", low)
    if m:
        return {"kind": "propose",
                "answer": f"I'll draft a remediation plan for finding #{m.group(1)}. Approve to generate it.",
                "refs": {"finding_id": int(m.group(1))},
                "task": {"type": "propose_plan", "args": {"finding_id": int(m.group(1))},
                         "summary": f"Draft remediation plan for finding #{m.group(1)}",
                         "impact": _ASSIST_WRITE_TOOLS["propose_plan"]["impact"]}}

    m = re.search(r"assign\s+(plan-\S+)\s+(?:to\s+)?(.+?)(?:\s+due\s+(\d{4}-\d{2}-\d{2}))?\s*$", low)
    if m:
        return {"kind": "propose",
                "answer": f"I'll assign {m.group(1)} to '{m.group(2).strip()}'. Approve to record it.",
                "refs": {},
                "task": {"type": "assign_task",
                         "args": {"plan_id": m.group(1), "owner": m.group(2).strip(),
                                  "due_date": m.group(3) or ""},
                         "summary": f"Assign {m.group(1)} to {m.group(2).strip()}",
                         "impact": _ASSIST_WRITE_TOOLS["assign_task"]["impact"]}}

    # ---- AiDR / threat-intelligence write proposals -------------------------
    m_collect = re.search(r"\b(collect|pull|gather|fetch)\b.{0,30}\b(events?|logs?|telemetry)\b", low)
    if m_collect:
        ref = _assist_find_asset_ref(db, low)
        args = {"asset": ref} if ref else {}
        target = f"asset {ref}" if ref else "all online agents"
        return {"kind": "propose",
                "answer": f"I'll queue AiDR security log collection on {target}. Approve to queue it; events appear after the next agent poll.",
                "refs": {},
                "task": {"type": "collect_security_events", "args": args,
                         "summary": f"Collect security events on {target}",
                         "impact": _ASSIST_WRITE_TOOLS["collect_security_events"]["impact"]}}

    if (re.search(r"(refresh|sync|update|scan).{0,35}(threat|feed|intel|intelligence|osv|nvd|kev|epss|cve)", low)
            or re.search(r"(threat|feed|intel|intelligence).{0,25}(sync|refresh|update)", low)) \
            and not re.search(r"(threat|feed).{0,20}(status|fresh|health|up.?to.?date|last sync)", low):
        return {"kind": "propose",
                "answer": "I'll force-refresh threat intelligence (OSV.dev, NVD, CISA KEV and FIRST EPSS) and re-run detection. This can take about two minutes. Approve to start it.",
                "refs": {},
                "task": {"type": "refresh_threat_feeds", "args": {},
                         "summary": "Refresh threat feeds and re-run detection",
                         "impact": _ASSIST_WRITE_TOOLS["refresh_threat_feeds"]["impact"]}}

    if "yara" in low:
        if re.search(r"\b(run|scan|start|execute|launch)\b", low):
            ref = _assist_find_asset_ref(db, low) or (_assist_last_asset(db, conv) and str(_assist_last_asset(db, conv)))
            if not ref:
                return {"kind": "answer",
                        "answer": "Which asset should I scan with YARA? For example: 'run YARA scan on asset WIN-VNMH19PLEHP'.",
                        "refs": {}}
            asset, candidates = _assist_resolve_asset(db, str(ref))
            if asset is None:
                return {"kind": "answer", "answer": f"No asset matches '{ref}'. Include a known asset name or id.",
                        "refs": {}}
            label = asset.hostname or asset.name or f"#{asset.id}"
            return {"kind": "propose",
                    "answer": f"I'll queue a YARA scan on {label} (#{asset.id}) using enabled rules. Approve to queue it.",
                    "refs": {"asset_id": asset.id, "asset_label": label},
                    "task": {"type": "run_yara_scan", "args": {"asset": str(asset.id)},
                             "summary": f"Run YARA scan on {label} (#{asset.id})",
                             "impact": _ASSIST_WRITE_TOOLS["run_yara_scan"]["impact"]}}
        d = _tool_yara_rules(db, {})
        lines = [f"YARA rules configured: {len(d['rules'])}."]
        for r in d["rules"][:10]:
            lines.append(f"- {r['name']} [{r['severity']}] {'enabled' if r['enabled'] else 'disabled'}"
                         f"{' (builtin)' if r['builtin'] else ''}, matches {r['match_count']}")
        return {"kind": "answer", "answer": "\n".join(lines),
                "refs": {"yara_rules": [r["name"] for r in d["rules"][:10]]}}

    m_rev = re.search(r"(review|triage|analy[sz]e).{0,30}incident\s*#?(\d+)", low)
    if m_rev:
        iid = int(m_rev.group(2))
        return {"kind": "propose",
                "answer": f"I'll run AI triage on incident #{iid} and summarise the evidence with recommended actions. Approve to start it.",
                "refs": {"incident_id": iid},
                "task": {"type": "review_incident", "args": {"incident_id": iid},
                         "summary": f"Run AI review on incident #{iid}",
                         "impact": _ASSIST_WRITE_TOOLS["review_incident"]["impact"]}}

    m_block = re.search(r"\b(block|deny|drop)\b.{0,25}\b((?:\d{1,3}\.){3}\d{1,3})\b", low)
    if m_block:
        ip = m_block.group(2)
        ref = _assist_find_asset_ref(db, low)
        if not ref:
            last = _assist_last_asset(db, conv)
            ref = str(last) if last else None
        if not ref:
            return {"kind": "answer",
                    "answer": f"Which asset should block {ip}? Include the asset, for example: 'block IP {ip} on asset WIN-VNMH19PLEHP'.",
                    "refs": {}}
        asset, candidates = _assist_resolve_asset(db, str(ref))
        if asset is None:
            return {"kind": "answer", "answer": f"No asset matches '{ref}'.", "refs": {}}
        label = asset.hostname or asset.name or f"#{asset.id}"
        return {"kind": "propose",
                "answer": f"I'll create a pending AiDR host block action for {ip} on {label} (#{asset.id}). It will still need approval in the AiDR Response desk before running. Approve to create the pending action.",
                "refs": {"asset_id": asset.id, "asset_label": label},
                "task": {"type": "block_ip", "args": {"ip": ip, "asset": str(asset.id),
                                                      "reason": "Requested via AI Assistant"},
                         "summary": f"Propose blocking {ip} on {label}",
                         "impact": _ASSIST_WRITE_TOOLS["block_ip"]["impact"]}}

    # ---- AiDR / threat-intelligence read routes -----------------------------
    if re.search(r"\bepss\b", low) and re.search(r"top|highest|riskiest|which|what|vulnerab|advis|show|list|priorit", low) \
            and not re.search(r"status|fresh|sync|update|refresh", low):
        d = _tool_threats_summary(db, {})
        rows = d.get("top_epss") or []
        if not rows:
            return {"kind": "answer",
                    "answer": "No EPSS scores are cached yet. Run a threat feed refresh to populate EPSS.",
                    "refs": {}}
        lines = [f"Top affecting advisories by FIRST EPSS (score date {rows[0].get('epss_date') or 'latest'}):"]
        for r in rows[:8]:
            kev = ", KEV" if r["known_exploited"] else ""
            lines.append(f"- {r['id']} [{r['severity']}{kev}] EPSS {float(r['epss']) * 100:.2f}% "
                         f"(percentile {float(r.get('epss_percentile') or 0) * 100:.0f}%) — {r['title']} "
                         f"on {', '.join(r['assets']) or 'asset'}")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"advisory_ids": [r["id"] for r in rows[:8]]}}

    if re.search(r"threat (feed|intel|intelligence)|feed (status|fresh|health)|threat.{0,15}(up.?to.?date|fresh|last sync)|last (threat )?sync|is (?:the )?threat intel|threat.{0,10}status", low) \
            or (re.search(r"\bepss\b", low) and re.search(r"status|fresh|sync|update|refresh|cache|date", low)):
        d = _tool_threat_feed_status(db, {})
        c = d["counts"]; rec = d["last_sync"] or {}; sched = d["schedule"]; fr = d["freshness"]
        lines = [f"Threat intelligence: OSV.dev {c['osv_advisories']} advisories, NVD {c['nvd_advisories']} advisories, "
                 f"EPSS {c['epss_cached']} scores ({c['epss_date'] or 'no date'}), CISA KEV {c['kev_count']} entries "
                 f"({c['kev_catalog'] or 'unknown catalog'})."]
        if rec:
            lines.append(f"Last sync: {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(float(rec.get('finished_at') or 0)))} "
                         f"by {rec.get('triggered_by', '?')}; forced refresh={rec.get('forced_refresh')}; "
                         f"warnings={len(rec.get('warnings') or [])}.")
        if fr:
            osv, nvd, epss = fr.get("osv", {}), fr.get("nvd", {}), fr.get("epss", {})
            lines.append(f"Cache ages: OSV {round(float(osv.get('age_seconds') or 0) / 60)}m, "
                         f"NVD {round(float(nvd.get('age_seconds') or 0) / 60)}m, "
                         f"EPSS {round(float(epss.get('age_seconds') or 0) / 60)}m; stale flags: "
                         f"OSV={osv.get('stale')}, NVD={nvd.get('stale')}, EPSS={epss.get('stale')}.")
        if sched.get("enabled"):
            due = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(float(sched.get('next_due_at') or 0))) if sched.get('next_due_at') else 'pending'
            lines.append(f"Schedule: every {sched.get('interval_hours')}h; next due {due}.")
        else:
            lines.append("Schedule: manual only.")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"threat_feed": True}}

    if re.search(r"\b(events?|logs?|siem|telemetry)\b|failed logins?|brute[ -]?force|suspicious activity|what happened", low) \
            and not re.search(r"collect|pull|gather|fetch|yara|firewall|config|threat feed|incident", low):
        args: dict = {}
        msev = re.search(r"\b(critical|high|medium|low)\b", low)
        if msev:
            args["severity"] = msev.group(1)
        mcat = re.search(r"\b(auth|process|yara|malware|network|system|privilege|account|configuration)\b", low)
        if mcat:
            args["category"] = mcat.group(1)
        mh = re.search(r"last\s+(\d+)\s*(minute|min|hour|h|day|d)s?", low)
        hours = 24
        if mh:
            n = int(mh.group(1)); unit = mh.group(2)
            hours = max(1, n // 60) if unit.startswith("min") else (n if unit.startswith("h") else n * 24)
        args["hours"] = str(hours)
        ref = _assist_find_asset_ref(db, low)
        if ref:
            args["asset"] = ref
        d = _tool_security_events(db, args)
        lines = [f"Security events (last {hours}h): {d['total']} matching; showing {d['returned']}."]
        for ev in d["events"][:8]:
            when = time.strftime('%m-%d %H:%M:%S', time.gmtime(float(ev.get("ts") or 0)))
            lines.append(f"- {when} [{ev.get('severity')}] {ev.get('source')}/{ev.get('category')} "
                         f"{ev.get('action') or ''} host={ev.get('hostname') or '—'}"
                         f"{(' user=' + ev.get('username')) if ev.get('username') else ''}"
                         f"{(' src=' + ev.get('src_ip')) if ev.get('src_ip') else ''}: "
                         f"{(ev.get('message') or '')[:140]}")
        if not d["total"]:
            lines.append("No events match. You can ask me to collect security events from the online agents.")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"event_ids": [e["id"] for e in d["events"][:8]], "event_filters": args}}

    if re.search(r"firewall|open ports?|listening ports?|managed rules?", low) \
            and not re.search(r"\b(block|allow|remove|add|create|approve|reject|deny)\b.{0,25}\b(ip|rule|port)", low):
        ref = _assist_find_asset_ref(db, low)
        d = _tool_firewall_status(db, {"asset": ref} if ref else {})
        if not d["hosts"]:
            return {"kind": "answer", "answer": "No host firewall snapshot matches. Hosts with AVDS agents report snapshots; try asking with an asset name.", "refs": {}}
        lines = ["Host firewall status:"]
        for h in d["hosts"][:4]:
            lines.append(f"- {h['hostname']} (online={h['online']}, engine={h['engine'] or 'none'}, rules={h['rule_count']}, supported={h['supported']})")
            if h.get("inbound_allow_ports"):
                lines.append(f"  Inbound allow ports: {', '.join(h['inbound_allow_ports'][:15])}")
            if h.get("managed_rules"):
                lines.append("  AiDR managed rules: " + "; ".join(f"{r.get('name')} {r.get('action')} {r.get('direction')} {r.get('protocol')}:{r.get('port') or 'any'} remote={r.get('remote')}" for r in h["managed_rules"][:6]))
            if h.get("pending_actions"):
                lines.append(f"  Pending firewall actions: {len(h['pending_actions'])}")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"hosts": [h["hostname"] for h in d["hosts"][:4]]}}

    if re.search(r"response actions?|pending actions?|active blocks?|blocked ips?|containment actions?", low):
        d = _tool_response_actions(db, {})
        actions = d["actions"]
        if not actions:
            return {"kind": "answer", "answer": "No AiDR response actions recorded.", "refs": {}}
        lines = [f"Recent AiDR response actions: {len(actions)}."]
        for a in actions[:10]:
            lines.append(f"- #{a['id']} {a['action_type']} {a['target']} [{a['status']}, {a['mode']}] "
                         f"asset={a.get('asset_id') or '—'} agent={a.get('agent_id') or '—'}"
                         f"{(' — ' + (a.get('reason') or '')[:100]) if a.get('reason') else ''}")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"action_ids": [a["id"] for a in actions[:10]]}}

    if re.search(r"\baidr\b|security operations|siem summary|xdr summary", low):
        d = _tool_aidr_overview(db, {})
        c = d["counts"]
        lines = [f"AiDR: {c.get('events_24h', 0)} events in 24h ({c.get('high_critical_24h', 0)} high/critical), "
                 f"{c.get('open_incidents', 0)} open incidents, {c.get('pending_reviews', 0)} pending AI reviews, "
                 f"{c.get('pending_actions', 0)} pending actions, {c.get('active_blocks', 0)} active block rules, "
                 f"{c.get('yara_enabled', 0)}/{c.get('yara_total', 0)} YARA rules enabled, "
                 f"{c.get('agents_reporting_24h', 0)} agents reporting."]
        for inc in d["recent_incidents"][:5]:
            lines.append(f"- Incident #{inc['id']} {inc['title']} [{inc['severity']}, {inc['status']}, ai={inc.get('ai_status') or 'none'}]"
                         f"{(' hosts=' + ','.join(inc.get('affected_hosts') or [])) if inc.get('affected_hosts') else ''}")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000], "refs": {}}

    if re.search(r"attack[ -]?paths?", low):
        from app import attack_paths as _ap
        m_from = re.search(r"from\s+asset\s*#?(\d+)", low)
        m_to = re.search(r"(?:to|toward|towards|->|→)\s+asset\s*#?(\d+)", low)
        entry = int(m_from.group(1)) if m_from else None
        target = int(m_to.group(1)) if m_to else None
        if entry is None and target is None:
            bare = re.findall(r"asset\s*#?(\d+)", low)
            if len(bare) >= 2:
                entry, target = int(bare[0]), int(bare[1])
            elif len(bare) == 1:
                target = int(bare[0])
        try:
            ana = _ap.analyze(db, entry_asset_id=entry, target_asset_id=target,
                               max_depth=5, max_paths=3)
        except (KeyError, ValueError):
            return {"kind": "answer",
                    "answer": "I can't analyze that: one of the assets does not "
                              "exist. Check the asset ids on the map and try again.",
                    "refs": {}}
        if not ana["paths"]:
            scope = ""
            if entry is not None or target is not None:
                scope = " between those points"
            return {"kind": "answer",
                    "answer": f"No attack paths found{scope}. Either the segment "
                              "is isolated or the inventory is missing the links.",
                    "refs": {}}
        lines = [f"Attack-path analysis (v{ana['analysis_version']}): "
                 f"{len(ana['entries'])} entr{'y' if len(ana['entries']) == 1 else 'ies'}, "
                 f"{len(ana['targets'])} high-value targets, top {len(ana['paths'])} shown."]
        for e in ana["entries"][:8]:
            lines.append(f"Entry asset #{e['id']}: {e['name']} (zone {e.get('zone', '')}).")
        for t in ana["targets"][:12]:
            lines.append(f"Target asset #{t['id']}: {t['name']} "
                         f"({t.get('criticality', '')} criticality).")
        node_ids: set = set()
        for p in ana["paths"]:
            node_ids.update([p["entry_id"], p["target_id"]] +
                            [h["to_id"] for h in p["hops"]])
            lines.append(f"#{p['rank']} (score {p['rank_score']}): {p['entry_name']} → "
                         f"{p['target_name']} — {p['length']} hop(s), "
                         f"{p['boundary_crossings']} zone crossing(s), "
                         f"{p['assumed_hops']} assumed hop(s).")
            for h in p["hops"]:
                flag = "ASSUMED" if h["assumed"] else h["connectivity"]
                lines.append(f"  {h['from_name']} —{h['rel']}→ {h['to_name']} "
                             f"[{flag}, rel #{h['relationship_id']}]: {h['note']}")
            if p["open_findings_count"]:
                rules = sorted({f["rule_id"] for f in p["open_findings"]})
                lines.append(f"  Open findings on path ({p['open_findings_count']}): "
                             + ", ".join(rules[:6]))
            if p["blast_radius"].get("services"):
                lines.append("  Services in blast radius: " +
                             ", ".join(s["name"] for s in p["blast_radius"]["services"]))
        lines.append("Assumed hops are plausible movement, not confirmed exploits — "
                     "validate them against network evidence.")
        _tlabel = None
        if target is not None:
            for t in ana["targets"]:
                if t["id"] == target:
                    _tlabel = t.get("hostname") or t["name"]
        refs = {"entry_asset_id": entry, "target_asset_id": target,
                "target_label": _tlabel,
                "asset_ids": sorted(node_ids)}
        refs = {k: v for k, v in refs.items() if v is not None}
        return {"kind": "answer", "answer": "\n".join(lines)[:4000], "refs": refs}

    m_prop = re.search(r"proposal\s*#?(\d+)", low)
    if m_prop or re.search(r"\bproposals?\b|\bsimulat", low):
        from app.proposals import service as _props
        if not m_prop:
            items = db.query(ArchProposal).order_by(ArchProposal.id.desc()).limit(5).all()
            if not items:
                return {"kind": "answer",
                        "answer": "No change proposals staged yet. Create one on the "
                                "Proposals page: stage edits, simulate, verify, approve.",
                        "refs": {}}
            lines = ["Most recent proposals:"]
            for it in items:
                lines.append(f"- #{it.id} {it.title} [{it.status}]")
            return {"kind": "answer", "answer": "\n".join(lines),
                    "refs": {"proposal_id": items[0].id}}
        pid = int(m_prop.group(1))
        try:
            det = _props._proposal_out(_props._get(db, pid), db)
        except KeyError:
            return {"kind": "answer",
                    "answer": f"Proposal #{pid} does not exist.", "refs": {}}
        lines = [f"Proposal #{det['id']}: {det['title']} [{det['status']}]"]
        if det["rationale"]:
            lines.append(f"Rationale: {det['rationale'][:300]}")
        names = {str(a.id): (a.name or a.hostname or f"asset {a.id}")
                 for a in db.query(Asset).all()}
        if det["changes"]:
            lines.append(f"Staged edits ({len(det['changes'])}):")
            for c in det["changes"][:6]:
                pay = dict(c["payload"]) if isinstance(c.get("payload"), dict) else {}
                for k in ("source_id", "target_id", "asset_id"):
                    if str(pay.get(k, "")).isdigit():
                        pay[k] = f"{pay[k]} ({names.get(str(pay[k]), '?')})"
                lines.append(f"- {c['op']}: {json.dumps(pay)[:200]}")
        else:
            lines.append("No edits staged yet.")
        if det["sim_runs"]:
            last = det["sim_runs"][-1]["result"]
            lines.append(f"Last simulation: {last.get('baseline', {}).get('hits', '?')} hits → "
                         f"{last.get('simulated', {}).get('hits', '?')} hits; "
                         f"{last.get('paths_removed', 0)} paths removed, "
                         f"{last.get('paths_added', 0)} added.")
            for v in last.get("verification", [])[:4]:
                lines.append(f"  {'PASS' if v.get('passed') else 'FAIL'} "
                             f"{v.get('criterion')}: {v.get('note', '')[:140]}")
            lines.append("Simulation result — not proof the change works in production.")
        else:
            lines.append("Not simulated yet.")
        nxt = {"draft": "Next: stage edits, then run a simulation.",
               "simulated": "Next: review the diff, then approve or reject.",
               "approved": "Next: apply it to live records when ready.",
               "applied": "Already applied to live records.",
               "rejected": "Rejected; no further action."}.get(det["status"], "")
        if nxt:
            lines.append(nxt)
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"proposal_id": det["id"]}}

    m_cve = re.search(r"cve-\d{4}-\d{4,}", low)
    if m_cve:
        from app import web_context as _wc
        cve_id = m_cve.group(0).upper()
        local = [f for f in _assist_open_findings(db)
                 if str(f.rule_id).upper() == cve_id]
        names = {str(a.id): (a.name or a.hostname or f"asset {a.id}")
                 for a in db.query(Asset).all()}
        lines = [f"{cve_id}: {len(local)} open finding(s) in this estate."]
        for f in local[:6]:
            lines.append(f"- #{f.id} [{f.severity}] on "
                         f"{names.get(str(f.asset_id), 'asset ' + str(f.asset_id))}")
        try:
            from app import vuln_intel as _vi
            epss_row = _vi.epss_scores().get(cve_id)
            if epss_row:
                lines.append(f"FIRST EPSS: {float(epss_row.get('epss') or 0) * 100:.2f}% exploitation probability "
                             f"(percentile {float(epss_row.get('percentile') or 0) * 100:.0f}%, "
                             f"score date {epss_row.get('date') or 'latest'}).")
        except Exception:
            pass
        try:
            _payload = _threat_exposure_payload(db)
            _matches = [a for a in _payload["advisories"]
                        if a.get("id") == cve_id or cve_id in (a.get("aliases") or [])]
            for _adv in _matches[:2]:
                _conf = len(_adv.get("confirmed") or [])
                lines.append(f"Tracked advisory: [{_adv.get('severity')}] source {_adv.get('source')}; "
                             f"fixed in {_adv.get('fixed')}; matched on {_conf} asset package(s).")
        except Exception:
            pass
        ctx = _wc.cve_context(cve_id)
        nvd, kev = ctx.get("nvd", {}), ctx.get("kev", {})
        if nvd.get("description"):
            when = str(nvd.get("retrieved_at") or "")
            lines.append(f"NVD ({nvd.get('source')}, retrieved {when[:10]}): "
                         f"{nvd['description'][:400]}")
            if nvd.get("cvss"):
                lines.append(f"NVD CVSS: {nvd['cvss']}.")
        else:
            lines.append(f"Live NVD lookup unavailable ({nvd.get('error', 'offline')}); "
                         f"using local records only.")
        if kev.get("known_exploited"):
            lines.append(f"CISA KEV: KNOWN EXPLOITED — {kev.get('vuln_name', '')} "
                         f"({kev.get('product', '')}), federal due {kev.get('due_date', '?')}. "
                         f"Patch immediately.")
        elif "error" not in kev:
            lines.append("CISA KEV: not listed as known-exploited.")
        if local:
            lines.append("Recommended tooling posture (evaluate before buying): "
                         "vulnerability scanner (OpenVAS / Tenable Nessus) plus "
                         "EDR on the affected assets (Wazuh / CrowdStrike Falcon).")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"cve_id": cve_id}}

    if re.search(r"outdated|end.?of.?life|\beol\b|unsupported (os|operating)|"
                 r"old operating|unpatched os|retired os|ancient os", low):
        rows = []
        for a in db.query(Asset).filter(Asset.retired == 0).all():
            ev = detection._evidence(a)
            st = _assist_os_status(a, ev if isinstance(ev, dict) else {})
            if st["supported"] is False or st["patch_overdue_days"]:
                rows.append((a, st))
        if not rows:
            return {"kind": "answer",
                    "answer": "No outdated operating systems recorded: every inventoried "
                              "OS reports vendor support with no overdue patches. (Absence of "
                              "evidence is not proof — unrecorded devices are not covered.)",
                    "refs": {}}
        unsupported = [(a, s) for a, s in rows if s["supported"] is False]
        overdue = [(a, s) for a, s in rows if (s["patch_overdue_days"] or 0) > 0]
        lines = []
        if unsupported:
            lines.append(f"Outdated OS, no vendor fixes ({len(unsupported)}):")
            for a, s in unsupported[:8]:
                lines.append(f"- {a.name or a.hostname} (#{a.id}): {s['os_name']} "
                             f"[{a.criticality}]")
        if overdue:
            lines.append(f"Patching overdue ({len(overdue)}):")
            for a, s in overdue[:8]:
                lines.append(f"- {a.name or a.hostname} (#{a.id}): "
                             f"{s['patch_overdue_days']} days past policy")
        lines.append("Verify end-of-life dates with the vendor, then migrate, isolate, "
                     "or accept the risk in writing — in that order.")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"asset_ids": [a.id for a, _ in rows[:8]],
                         "outdated_os": True}}

    if re.search(r"\btools?\b|recommend|prox(?:y|ies)|\bdlp\b|\bsiem\b|\bedr\b|"
                 r"\bwaf\b|open.?source|\bpaid\b|\bproducts?\b", low) \
            and not re.search(r"you (have|offer|support)|capabilit", low):
        from app import tool_catalog as _tc3
        _wanted = [("external_exposure", r"prox(?:y|ies)|\bwaf\b|reverse|filter|exposure"),
                   ("data_exfiltration", r"\bdlp\b|exfiltrat|egress|data.?loss"),
                   ("low_monitoring", r"\bsiem\b|logging|log.management"),
                   ("missing_edr", r"\bedr\b|endpoint"),
                   ("network_ids", r"firewall|\bnids\b|\bids\b|\bips\b|intrusion|suricata|snort"),
                   ("no_backup", r"backup|restore|ransomware"),
                   ("mutable_backup", r"immutable"),
                   ("missing_mfa", r"\bmfa\b|2fa|multifactor|single.sign|\bsso\b"),
                   ("shared_admin", r"\bpam\b|password.vault|privileged.access"),
                   ("remote_admin", r"jump|bastion|remote.access|\bvpn\b|zero.trust|\bztna\b"),
                   ("unnecessary_services", r"scanner|nessus|openvas|qualys|pentest|vuln"),
                   ("unsupported_os", r"\bpatch\b|\bwsus\b|lifecycle|\beol\b")]
        requested = [gap for gap, pat in _wanted if re.search(pat, low)]
        assets = db.query(Asset).filter(Asset.retired == 0).all()
        gap_counts: dict[str, int] = {}
        for a in assets:
            ev = detection._evidence(a)
            sup = ((ev.get("os") or {}).get("supported")
                   if isinstance(ev, dict) else None)
            for g in _tc3.gaps_for_evidence(ev if isinstance(ev, dict) else {},
                                            sup, zone=a.zone, kind=a.kind):
                gap_counts[g] = gap_counts.get(g, 0) + 1
        top = sorted(gap_counts, key=lambda g: -gap_counts[g])[:4]
        ordered = list(dict.fromkeys(requested + top))[:5]
        if not ordered:
            return {"kind": "answer",
                    "answer": "No tooling gaps detected in the recorded evidence: EDR, "
                              "monitoring, backups, MFA and exposure all look covered. "
                              "Tell me which capability you want to strengthen anyway.",
                    "refs": {}}
        lines = [f"Tooling to evaluate — open-source and paid "
                 f"({len(assets)} assets assessed):"]
        for r in _tc3.recommend(ordered, limit=5):
            scope = ("you asked about" if r["gap"] in requested
                     else f"{gap_counts.get(r['gap'], 0)} estate asset(s)")
            lines.append(f"- {r['category']} [{scope}]: {r['why'][:160]}")
            lines.append(f"  Open-source: {', '.join(r['open_source'][:3])}.")
            lines.append(f"  Commercial: {', '.join(r['commercial'][:3])}. {r['note']}")
        return {"kind": "answer", "answer": "\n".join(lines)[:4000],
                "refs": {"gaps": ordered}}

    mid_f = re.search(r"finding\s*#?(\d+)", low)
    if mid_f and not re.search(r"\basset\b", low):
        f = db.query(Finding).filter(Finding.id == int(mid_f.group(1))).first()
        if not f:
            return {"kind": "answer",
                    "answer": f"Finding #{mid_f.group(1)} does not exist.", "refs": {}}
        alabel = _assist_asset_label(db, f.asset_id)
        return {"kind": "answer",
                "answer": f"Finding #{f.id}: {f.rule_id} [{f.severity}] on {alabel}, "
                          f"workflow {f.workflow}. Detail: {(f.detail or '')[:400]}",
                "refs": {"finding_id": f.id, "asset_id": f.asset_id,
                         "asset_label": alabel}}
    mid_i = re.search(r"incident\s*#?(\d+)", low)
    if mid_i and not re.search(r"\basset\b", low):
        try:
            d = _tool_incident_details(db, {"id": mid_i.group(1)})
        except ValueError:
            return {"kind": "answer",
                    "answer": f"Incident #{mid_i.group(1)} does not exist.", "refs": {}}
        i = d["incident"]
        return {"kind": "answer",
                "answer": f"Incident #{i['id']}: {i['title']} [{i['severity']}, {i['status']}], "
                          f"commander: {i['commander'] or 'unassigned'}. "
                          f"{d['events']} recorded events.",
                "refs": {"incident_id": i["id"]}}
    m = re.search(r"\basset\s+#?([A-Za-z0-9_.\-]+)", low)
    if not m or m.group(1).lower() in ("health", "status", "list", "all", "details"):
        m = re.search(r"(?:host|server|machine|investigate|tell me about|details?(?: of| for| on)?)\s+([A-Za-z0-9_.\-]+)", low)
    pron = re.search(r"\b(this|that|it|the asset|the server|the machine)\b", low)
    ref = None
    if m and m.group(1).lower() not in ("health", "status", "list", "all"):
        ref = m.group(1)
    elif pron:
        last = _assist_last_asset(db, conv)
        ref = str(last) if last else None
        if not ref:
            return {"kind": "answer",
                    "answer": "Which asset? Give me a name, hostname, or id — for example 'asset app01'.",
                    "refs": {}}
    if ref:
        asset, candidates = _assist_resolve_asset(db, ref)
        if asset is None:
            if candidates:
                names = ", ".join(f"{a.name or a.hostname} (#{a.id})" for a in candidates[:8])
                return {"kind": "answer",
                        "answer": f"Multiple assets match '{ref}': {names}. Which one?",
                        "refs": {}}
            return {"kind": "answer",
                    "answer": f"No asset matches '{ref}'. Search known names with 'search assets'.",
                    "refs": {}}
        d = _tool_asset_details(db, {"ref": str(asset.id)})
        a = d["asset"]
        lines = [f"{a['name']} ({a['hostname'] or 'no hostname'}) — {a['kind']}, "
                 f"zone {a['zone']}, status {a['status']}, criticality {a['criticality']}.",
                 f"Owner: {a['owner'] or 'unassigned'}. Relationships: {d['relationships']}."]
        os_st = d.get("os_status", {})
        sup = os_st.get("supported")
        os_line = f"OS: {os_st.get('os_name', 'unknown')} — vendor support: " + \
            ("yes" if sup is True else "NO (outdated — no security fixes)" if sup is False
             else "unknown (not recorded)")
        od = os_st.get("patch_overdue_days")
        if od is not None:
            os_line += f"; patching {'current' if od == 0 else f'{od} days overdue'}"
        lines.append(os_line + ".")
        ep, bk = d.get("endpoint", {}), d.get("backup", {})
        lines.append(f"Endpoint: EDR {'installed' if ep.get('edr') else 'NOT installed'}, "
                     f"monitoring coverage {ep.get('monitoring_coverage', '?')}. "
                     f"Backup: " + ("not required" if not bk.get("required")
                                    else f"target {bk.get('target') or 'missing'}, "
                                         f"{'immutable' if bk.get('immutable') else 'MUTABLE'}") + ".")
        if d["open_findings"]:
            lines.append(f"Open findings ({len(d['open_findings'])}):")
            for f in d["open_findings"][:6]:
                lines.append(f"- #{f['id']} {f['rule_id']} [{f['severity']}] {f['detail'][:140]}")
        else:
            lines.append("No open findings recorded for this asset.")
        from app import tool_catalog as _tc
        ev = detection._evidence(asset) if isinstance(detection._evidence(asset), dict) else {}
        gaps = _tc.gaps_for_evidence(ev, sup, zone=a["zone"], kind=a["kind"])
        recs = _tc.recommend(gaps, limit=2)
        if recs:
            lines.append("Recommended tooling for its gaps (evaluate before buying):")
            for r in recs:
                lines.append(f"- {r['category']}: open-source: {', '.join(r['open_source'][:2])}; "
                             f"commercial: {', '.join(r['commercial'][:2])}. {r['note']}")
        _assist_remember_asset(db, conv, asset.id)
        refs = {"asset_id": asset.id,
                "asset_label": asset.hostname or asset.name or f"#{asset.id}"}
        if sup is False:
            refs["outdated_os"] = True
        return {"kind": "answer", "answer": "\n".join(lines), "refs": refs}

    if re.search(r"attention|unhealthy|offline|degraded|at.?risk|\bdown\b|needs?", low):
        assets = db.query(Asset).filter(Asset.retired == 0).all()
        bad = [a for a in assets if str(a.status).lower() != "operational"]
        findings = _assist_open_findings(db)
        crit_assets: dict[str, int] = {}
        for f in findings:
            if str(f.severity).lower() in ("critical", "high"):
                crit_assets[str(f.asset_id)] = crit_assets.get(str(f.asset_id), 0) + 1
        names = {str(a.id): (a.name or a.hostname) for a in assets}
        lines = []
        if bad:
            lines.append(f"Non-operational assets ({len(bad)}): " +
                         ", ".join(f"{a.name or a.hostname} ({a.status})" for a in bad[:10]))
        else:
            lines.append("All assets report operational status.")
        if crit_assets:
            lines.append("Assets with critical/high findings:")
            for aid, n in sorted(crit_assets.items(), key=lambda x: -x[1])[:8]:
                lines.append(f"- {names.get(aid, aid)}: {n}")
        else:
            lines.append("No critical or high findings open.")
        return {"kind": "answer", "answer": "\n".join(lines),
                "refs": {"asset_ids": [a.id for a in bad[:10]]}}

    if "finding" in low:
        msev = re.search(r"\b(critical|high|medium|low)\b", low)
        mid = re.search(r"finding\s*#?(\d+)", low)
        args: dict = {}
        if msev:
            args["severity"] = msev.group(1)
        if mid:
            f = db.query(Finding).filter(Finding.id == int(mid.group(1))).first()
            if not f:
                return {"kind": "answer",
                        "answer": f"Finding #{mid.group(1)} does not exist.", "refs": {}}
            alabel = _assist_asset_label(db, f.asset_id)
            return {"kind": "answer",
                    "answer": f"Finding #{f.id}: {f.rule_id} [{f.severity}] on {alabel}, "
                              f"workflow {f.workflow}. Detail: {(f.detail or '')[:400]}",
                    "refs": {"finding_id": f.id, "asset_id": f.asset_id,
                             "asset_label": alabel}}
        d = _tool_list_findings(db, args)
        lines = [f"Open findings: {d['count']}."]
        _anames = {str(a.id): (a.hostname or a.name or f"#{a.id}")
                   for a in db.query(Asset).filter(Asset.retired == 0).all()}
        for f in d["findings"][:8]:
            lines.append(f"- #{f['id']} {f['rule_id']} [{f['severity']}] "
                         f"{_anames.get(str(f['asset_id']), '#' + str(f['asset_id']))}")
        if d["count"] > 8:
            lines.append(f"... and {d['count'] - 8} more. Narrow with a severity or asset.")
        return {"kind": "answer", "answer": "\n".join(lines),
                "refs": {"finding_ids": [f["id"] for f in d["findings"][:8]]}}

    if "incident" in low:
        mid = re.search(r"incident\s*#?(\d+)", low)
        if mid:
            try:
                d = _tool_incident_details(db, {"id": mid.group(1)})
            except ValueError:
                return {"kind": "answer",
                        "answer": f"Incident #{mid.group(1)} does not exist.", "refs": {}}
            i = d["incident"]
            return {"kind": "answer",
                    "answer": f"Incident #{i['id']}: {i['title']} [{i['severity']}, {i['status']}], "
                              f"commander: {i['commander'] or 'unassigned'}. "
                              f"{d['events']} recorded events.",
                    "refs": {"incident_id": i["id"]}}
        d = _tool_list_incidents(db, {})
        if not d["incidents"]:
            return {"kind": "answer", "answer": "No incidents recorded.", "refs": {}}
        lines = ["Recent incidents:"]
        for i in d["incidents"][:8]:
            lines.append(f"- #{i['id']} {i['title']} [{i['severity']}, {i['status']}]")
        return {"kind": "answer", "answer": "\n".join(lines),
                "refs": {"incident_ids": [i["id"] for i in d["incidents"][:8]]}}

    if re.search(r"recover|readiness|rto|last (recovery )?run", low):
        d = _tool_recovery_status(db, {})
        lines = [f"Recovery readiness: {d['services_ready']} services ready."]
        if d["not_ready"]:
            lines.append("Not ready: " + ", ".join(d["not_ready"]))
        if d["last_run"]:
            lr = d["last_run"]
            lines.append(f"Last run #{lr['run_id']} ({lr['scenario']}): "
                         f"{lr['steps_success']} ok / {lr['steps_failed']} failed.")
        else:
            lines.append("No recovery run recorded yet.")
        return {"kind": "answer", "answer": "\n".join(lines),
                "refs": {"run_id": (d["last_run"] or {}).get("run_id")}}

    if re.search(r"threat|advis|cve|kev|exploit|vulnerab", low):
        d = _tool_threats_summary(db, {})
        if not d["affecting_environment"]:
            return {"kind": "answer",
                    "answer": "No live OSV/NVD/curated advisory currently matches declared asset software. "
                              "Assets without software inventory cannot be evaluated - see the Threats page for the full exposure table.",
                    "refs": {}}
        c = d.get("counts", {})
        feed = d.get("feed", {})
        lines = [f"{d['affecting_environment']} advisories affect this environment "
                 f"({c.get('crit_high_affecting', 0)} critical/high, {c.get('kev_affecting', 0)} KEV, "
                 f"{c.get('epss_ge_10pct_affecting', 0)} EPSS >= 10%). Top:"]
        for r in d["top"][:6]:
            kev = " (known exploited)" if r["known_exploited"] else ""
            epss = f", EPSS {float(r['epss']) * 100:.1f}%" if r.get("epss") is not None else ""
            lines.append(f"- {r['id']} [{r['severity']}]{kev}{epss}: {r['confirmed']} confirmed, "
                         f"{r['potential']} potential - {', '.join(r['assets'])}")
        if feed.get("epss_cached") is not None:
            lines.append(f"Feed cache: EPSS {feed.get('epss_cached')} scores ({feed.get('epss_date') or 'no date'}); "
                         f"last sync {(feed.get('sync') or {}).get('finished_at') and time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(float((feed.get('sync') or {}).get('finished_at')))) or 'never'}.")
        return {"kind": "answer", "answer": "\n".join(lines),
                "refs": {"advisory_ids": [r["id"] for r in d["top"][:6]]}}

    if re.search(r"overview|posture|summary|summary|status|environment|health|how are we", low):
        d = _tool_environment_overview(db, {})
        lines = [f"Environment: {d['assets']} assets "
                 f"({len(d['degraded_assets'])} non-operational), "
                 f"{d['open_findings']} open findings ({d['critical_high']} critical/high), "
                 f"{d['active_incidents']} active incidents.",
                 f"Threat exposure: {d['confirmed_exposure']} confirmed, "
                 f"{d['potential_exposure']} potential across {d['advisories']} curated advisories."]
        ti = d.get("threat_intel") or {}
        if ti.get("osv_advisories") or ti.get("nvd_advisories"):
            rec = ti.get("last_sync") or {}
            age = ""
            if rec.get("finished_at"):
                age = f"; last sync {max(0, int((time.time() - float(rec['finished_at'])) / 60))}m ago"
            lines.append(f"Live threat intel: OSV.dev {ti.get('osv_advisories', 0)} advisories, "
                         f"NVD {ti.get('nvd_advisories', 0)} advisories, EPSS {ti.get('epss_cached', 0)} scores "
                         f"({ti.get('epss_date') or 'no date'}), KEV {rec.get('kev_catalog') or 'unknown'}{age}.")
        ac = d.get("aidr") or {}
        if ac:
            lines.append(f"AiDR: {ac.get('events_24h', 0)} events (24h), {ac.get('high_critical_24h', 0)} high/critical, "
                         f"{ac.get('open_incidents', 0)} open incidents, {ac.get('pending_actions', 0)} pending actions, "
                         f"{ac.get('active_blocks', 0)} active blocks, {ac.get('yara_enabled', 0)} YARA rules enabled.")
        return {"kind": "answer", "answer": "\n".join(lines), "refs": {}}

    return {"kind": "answer",
            "answer": "I can't do that with the connected systems. I can query assets, findings, "
                      "incidents, recovery, threats, attack paths, change proposals, outdated "
                      "operating systems and CVE context (live NVD/CISA lookup), and recommend "
                      "defensive tooling, "
                      "and — with your approval — create incidents, "
                      "draft remediation plans, assign tasks, run assessments, or run recovery "
                      "simulations. Ask 'what can you do' for the full list.",
            "refs": {}}


def _assist_polish(question: str, context_answer: str) -> tuple[str, str]:
    """Rephrase verified context with the live model; fall back to template."""
    from app.ai import ai_service
    from app.ai.muse_spark_adapter import ASSISTANT_SYSTEM, complete_text
    from app.ai.config import load_ai_config
    try:
        res = complete_text(ASSISTANT_SYSTEM,
                            f"Question: {question}\nVerified context:\n{context_answer}",
                            load_ai_config())
    except Exception:
        return context_answer, "fallback"
    if not res.ok:
        return context_answer, "fallback"
    return res.text, res.model_used


def _assist_war_room_route(db: Session, inc: Incident, text: str,
                           actor: str) -> dict | None:
    """Incident-scoped answer for War Room conversations (Phase 1)."""
    low = (text or "").strip().lower()
    if not low:
        return None
    # Let generic non-incident questions delegate to the normal router.
    if re.search(r"\bcve-\d|top epss|outdated (os|operating)|attack path|recovery|"
                 r"what can you (do|help)|capabilit|recommend .*tool|overview of my environment", low):
        return None
    # "run AI review" / "triage this incident" becomes an approval task.
    if re.search(r"\b(review|triage|analy[sz]e)\b", low) and not re.search(r"what happened|summary|summari[sz]e", low):
        return {"kind": "propose",
                "answer": f"I'll run AI triage on incident #{inc.id} ({inc.title}) and update its review with evidence and recommended actions. Approve to start it.",
                "refs": {"incident_id": inc.id},
                "task": {"type": "review_incident", "args": {"incident_id": inc.id},
                         "summary": f"Run AI review on incident #{inc.id}",
                         "impact": _ASSIST_WRITE_TOOLS["review_incident"]["impact"]}}
    try:
        d = _tool_incident_details(db, {"id": inc.id})
    except Exception:  # noqa: BLE001
        return None
    i = d["incident"]
    hosts = i.get("affected_hosts") or []
    sample = d.get("security_event_sample") or []
    reviews = d.get("ai_reviews") or []
    actions = d.get("actions") or []
    pending = [a for a in actions if a.get("status") == "pending_approval"]
    lines: List[str] = []
    if re.search(r"what happened|timeline|evidence|explain|brief|history|events", low):
        lines.append(f"Incident #{i['id']}: {i['title']} [{i['severity']}, {i['status']}].")
        lines.append(f"Affected hosts: {', '.join(hosts) if hosts else 'none identified'}. "
                     f"{d.get('security_events', 0)} correlated security event(s), "
                     f"{d.get('events', 0)} timeline entr{'y' if d.get('events') == 1 else 'ies'}.")
        if sample:
            lines.append("Recent evidence:")
            for ev in sample[:5]:
                lines.append(f"- [{ev.get('severity')}] {ev.get('source')} {ev.get('action') or ev.get('category')} "
                             f"on {ev.get('hostname') or 'host'}: {(ev.get('message') or '')[:220]}")
        if d.get("recent"):
            lines.append("Latest timeline:")
            for ev in d["recent"][:5]:
                lines.append(f"- {ev.get('kind')}: {(ev.get('detail') or '')[:220]}")
        if reviews:
            r = reviews[0]
            lines.append(f"Latest AI review ({r.get('model')}, confidence {round((r.get('confidence') or 0) * 100)}%): "
                         f"{(r.get('summary') or '').strip()[:500]}")
    elif re.search(r"contain|next|what should|what do|first|safe|isolate|block|lateral|stop|plan|recommend|response action", low):
        lines.append(f"Containment view for incident #{i['id']} — {i['title']} [{i['severity']}, {i['status']}].")
        if hosts:
            lines.append(f"Prioritise affected host(s): {', '.join(hosts)}. Verify scope before isolating broadly.")
        if reviews:
            r = reviews[0]
            lines.append(f"Latest AI triage: {(r.get('summary') or '').strip()[:400]}")
            if r.get("next_steps"):
                lines.append("Recommended next steps from the latest review:")
                for step in r["next_steps"][:5]:
                    lines.append(f"- {step}")
        if pending:
            lines.append(f"{len(pending)} action(s) await operator approval: ")
            for a in pending[:5]:
                lines.append(f"- #{a['id']} {a['action_type']} {a['target']} ({a['status']})")
            lines.append("Approve or reject them in the War Room action console; nothing runs without approval unless high-alert mode is armed.")
        else:
            lines.append("No response actions are pending approval. Suggested actions from the review or evidence can be proposed from the action console.")
        if sample:
            ip = next((ev.get("src_ip") for ev in sample if ev.get("src_ip")), "")
            if ip:
                lines.append(f"External source observed in evidence: {ip} — consider blocking at the host firewall after confirming scope.")
    elif re.search(r"host|affected|asset|which machine|target", low):
        lines.append(f"Affected host(s) for incident #{i['id']}: {', '.join(hosts) if hosts else 'none identified yet'}.")
        if sample:
            lines.append("Evidence sources:")
            for ev in sample[:6]:
                lines.append(f"- {ev.get('hostname') or 'unknown'} · {ev.get('source')} · {ev.get('action') or ev.get('category')} · "
                             f"{(ev.get('message') or '')[:160]}")
    elif re.search(r"review|summary|summari[sz]e|status|update|handoff", low):
        lines.append(f"Incident #{i['id']}: {i['title']} — severity {i['severity']}, status {i['status']}, "
                     f"AI review {i.get('ai_status') or 'pending'}.")
        lines.append(f"Commander: {i.get('commander') or 'unassigned'} · affected hosts: "
                     f"{', '.join(hosts) if hosts else 'none identified'} · "
                     f"{d.get('security_events', 0)} correlated event(s) · {len(actions)} response action(s).")
        if reviews:
            r = reviews[0]
            lines.append(f"AI summary ({r.get('model')}, severity {r.get('severity')}, confidence "
                         f"{round((r.get('confidence') or 0) * 100)}%): {(r.get('summary') or '').strip()[:600]}")
        if pending:
            lines.append(f"Pending approvals: " + "; ".join(f"#{a['id']} {a['action_type']} {a['target']}" for a in pending[:5]) + ".")
        if sample:
            lines.append(f"Latest evidence: [{sample[0].get('severity')}] {sample[0].get('source')} "
                         f"{sample[0].get('action') or sample[0].get('category')} on {sample[0].get('hostname') or 'host'} — "
                         f"{(sample[0].get('message') or '')[:240]}")
        if not reviews:
            lines.append("No AI review has run yet — use Run AI review in the War Room command bar or ask me to run AI review.")
    else:
        lines.append(f"War Room context — incident #{i['id']}: {i['title']} [{i['severity']}, {i['status']}].")
        lines.append(f"Affected hosts: {', '.join(hosts) if hosts else 'none identified'}; "
                     f"{d.get('security_events', 0)} correlated event(s); {len(pending)} pending action(s).")
        if reviews:
            lines.append(f"AI review summary: {(reviews[0].get('summary') or '').strip()[:350]}")
        if sample:
            lines.append(f"Latest evidence: {(sample[0].get('message') or sample[0].get('action') or '')[:240]}")
        lines.append("Ask: what happened, which hosts are affected, what should we do first, or summarize for handoff.")
    return {"kind": "answer", "answer": "\n".join(lines),
            "refs": {"incident_id": i["id"], "hosts": hosts}}


def _assist_answer(db: Session, conv: Conversation, user_text: str,
                   actor: str) -> tuple[str, dict | None, dict, str, list]:
    """Run the router, create a pending task when proposed, return
    (answer_text, task_row_or_None, refs, engine, followups). Enforces role
    gates on write tools. Engine is the live model id, 'fallback', or
    'policy' for role denials."""
    route = None
    bound_incident = int(getattr(conv, "incident_id", 0) or 0)
    if bound_incident:
        inc = db.query(Incident).filter(Incident.id == bound_incident).first()
        if inc is not None:
            route = _assist_war_room_route(db, inc, user_text, actor)
    if route is None:
        route = _assist_route(db, conv, user_text)
    task_row = None
    if route.get("kind") == "propose":
        proposal = route["task"]
        spec = _ASSIST_WRITE_TOOLS[proposal["type"]]
        if actor not in ("admin", "operator") and spec["min_role"] == "operator":
            return (f"That action needs an operator role — you are '{actor}'. "
                    "Switch roles in the sidebar to proceed.", None, {}, "policy", [])
        task_row = AITask(conversation_id=conv.id, requested_by=actor,
                          task_type=proposal["type"],
                          target_json=json.dumps(proposal["args"]),
                          status="pending_approval", requires_approval=1,
                          correlation_id=f"task-{uuid.uuid4().hex[:8]}")
        db.add(task_row)
        db.commit()
        db.refresh(task_row)
        _assist_audit(db, actor, "ai_task_proposed",
                      f"{proposal['type']} corr={task_row.correlation_id}")
        answer = route["answer"] + " Reply Approve (or use the task card) to proceed."
    else:
        answer = route["answer"]
    refs = route.get("refs", {})
    polished, model_used = _assist_polish(user_text, answer)
    if task_row is not None:
        polished += f"\n\nTask {task_row.correlation_id} is waiting for approval."
    followups = _assist_followups(refs, route.get("kind", "answer"), task_row)
    return polished, task_row, refs, model_used, followups


class AIConversationIn(BaseModel):
    title: str = Field(default="", max_length=120)
    incident_id: int | None = None


class AIMessageIn(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class AIRenameIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)


class AIImportIn(BaseModel):
    export: dict = Field(default_factory=dict)


def _assist_conv_out(db: Session, conv: Conversation) -> dict:
    last = (db.query(ChatMessage).filter(ChatMessage.conversation_id == conv.id)
            .order_by(ChatMessage.id.desc()).first())
    return {"id": conv.id, "title": conv.title, "updated_at": conv.updated_at,
            "preview": ((last.content if last else "")[:120]),
            "incident_id": int(getattr(conv, "incident_id", 0) or 0),
            "expired": _assist_expired(conv),
            "expires_at": (conv.updated_at or 0) + _ASSIST_TTL_SECONDS}


_ASSIST_TTL_SECONDS = 24 * 3600
_ASSIST_EXPORT_VERSION = 1


def _assist_expired(conv: Conversation) -> bool:
    return (time.time() - (conv.updated_at or 0)) > _ASSIST_TTL_SECONDS


def _assist_followups(refs: dict, route_kind: str, task_row) -> list[str]:
    """Context-aware next questions derived from the refs just answered."""
    out: list[str] = []
    if task_row is not None:
        return out
    aid = refs.get("asset_id")
    if aid is not None:
        lbl = refs.get("asset_label") or f"#{aid}"
        out += [f"Show open findings for asset {lbl} (#{aid})",
                f"What threats affect {lbl}?"]
    for fid in (refs.get("finding_ids") or [])[:1]:
        out.append(f"Draft a remediation plan for finding #{fid}")
    if refs.get("incident_id") is not None:
        out.append(f"Show incident #{refs['incident_id']} details")
    if refs.get("run_id") is not None:
        out.append("Is recovery ready? Show the last run.")
    if refs.get("target_asset_id") is not None:
        tid = refs["target_asset_id"]
        tlbl = refs.get("target_label") or f"#{tid}"
        out.append(f"Show open findings for asset {tlbl} (#{tid})")
    if refs.get("outdated_os"):
        out.append("Which devices run outdated operating systems?")
    if refs.get("proposal_id") is not None:
        out.append("List all proposals")
    if refs.get("advisory_ids"):
        out.append("Which assets require attention?")
    if not out:
        if route_kind == "propose":
            return out
        out = ["Give me an overview of my environment.",
               "What threats affect my assets?",
               "What can I ask you to do?"][:2]
    return out[:3]


@app.get("/api/ai/health")
def api_ai_health():
    """Assistant + provider availability. No secrets exposed."""
    from app.ai import ai_service
    st = ai_service.status()
    tools = {**{k: {"level": v["level"], "confirm": v["confirm"]} for k, v in _ASSIST_READ_TOOLS.items()},
             **{k: {"level": v["level"], "confirm": v["confirm"]} for k, v in _ASSIST_WRITE_TOOLS.items()}}
    return {"assistant": "ready", "provider": st.get("provider"), "model_id": st.get("model_id"),
            "model_available": st.get("model_available"), "mode": st.get("mode"),
            "tools": tools}


@app.get("/api/ai/capabilities")
def api_ai_capabilities():
    read = {k: {"description": v["description"], "level": v["level"],
                "confirm": v["confirm"], "min_role": "viewer"}
            for k, v in _ASSIST_READ_TOOLS.items()}
    write = {k: {"description": v["description"], "level": v["level"],
                 "confirm": v["confirm"], "min_role": v["min_role"],
                 "impact": v["impact"]} for k, v in _ASSIST_WRITE_TOOLS.items()}
    return {"read": read, "write": write,
            "note": "Write tools require operator role and explicit approval in chat."}


@app.post("/api/ai/conversations", status_code=201)
def api_ai_conv_create(body: AIConversationIn | None = None,
                       db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None),
                       x_role: str | None = Header(default=None)):
    user = _assist_actor(authorization, x_role)
    inc_id = int(body.incident_id or 0) if body and body.incident_id else 0
    if inc_id and db.get(Incident, inc_id) is None:
        raise HTTPException(404, "incident not found")
    conv = Conversation(user_id=user, title=(body.title if body and body.title else "New conversation")[:120],
                        incident_id=inc_id)
    db.add(conv)
    db.commit()
    db.refresh(conv)
    return _assist_conv_out(db, conv)


@app.get("/api/ai/conversations")
def api_ai_conv_list(db: Session = Depends(get_db),
                     authorization: str | None = Header(default=None),
                     x_role: str | None = Header(default=None)):
    user = _assist_actor(authorization, x_role)
    convs = (db.query(Conversation).filter(Conversation.user_id == user)
             .order_by(Conversation.updated_at.desc()).all())
    return [_assist_conv_out(db, c) for c in convs]


@app.get("/api/ai/conversations/{cid}")
def api_ai_conv_get(cid: int, db: Session = Depends(get_db),
                    authorization: str | None = Header(default=None),
                    x_role: str | None = Header(default=None)):
    conv = _assist_get_conv(db, cid, _assist_actor(authorization, x_role))
    msgs = (db.query(ChatMessage).filter(ChatMessage.conversation_id == cid)
            .order_by(ChatMessage.id).all())
    return {"id": conv.id, "title": conv.title, "updated_at": conv.updated_at,
            "incident_id": int(getattr(conv, "incident_id", 0) or 0),
            "expired": _assist_expired(conv),
            "messages": [{"id": m.id, "role": m.role, "content": m.content,
                          "meta": json.loads(m.meta_json or "{}")} for m in msgs]}


@app.patch("/api/ai/conversations/{cid}")
def api_ai_conv_rename(cid: int, body: AIRenameIn, db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None),
                       x_role: str | None = Header(default=None)):
    conv = _assist_get_conv(db, cid, _assist_actor(authorization, x_role))
    conv.title = body.title.strip()[:120]
    conv.updated_at = time.time()
    db.commit()
    return _assist_conv_out(db, conv)


@app.delete("/api/ai/conversations/{cid}")
def api_ai_conv_delete(cid: int, db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None),
                       x_role: str | None = Header(default=None)):
    conv = _assist_get_conv(db, cid, _assist_actor(authorization, x_role))
    db.query(ChatMessage).filter(ChatMessage.conversation_id == cid).delete()
    db.query(AITask).filter(AITask.conversation_id == cid).delete()
    db.delete(conv)
    db.commit()
    return {"deleted": True}


@app.get("/api/ai/conversations/{cid}/export")
def api_ai_export(cid: int, db: Session = Depends(get_db),
                  authorization: str | None = Header(default=None),
                  x_role: str | None = Header(default=None)):
    """Download a conversation (messages + task summaries) as versioned JSON."""
    conv = _assist_get_conv(db, cid, _assist_actor(authorization, x_role))
    msgs = (db.query(ChatMessage).filter(ChatMessage.conversation_id == cid)
            .order_by(ChatMessage.id).all())
    tasks = db.query(AITask).filter(AITask.conversation_id == cid).all()
    return {"version": _ASSIST_EXPORT_VERSION, "exported_at": time.time(),
            "conversation": {"title": conv.title},
            "messages": [{"role": m.role, "content": m.content} for m in msgs][:200],
            "tasks": [{"type": t.task_type, "status": t.status,
                       "target": json.loads(t.target_json or "{}")}
                      for t in tasks][:100]}


@app.post("/api/ai/conversations/import", status_code=201)
def api_ai_import(body: AIImportIn, db: Session = Depends(get_db),
                  authorization: str | None = Header(default=None),
                  x_role: str | None = Header(default=None)):
    """Restore a previously exported conversation as a new thread.

    Tasks import as history only — pending_approval never survives an import,
    so nothing imported can execute without a fresh in-chat approval.
    """
    user = _assist_actor(authorization, x_role)
    exp = body.export or {}
    if exp.get("version") != _ASSIST_EXPORT_VERSION:
        raise HTTPException(422, "unsupported export version")
    title = str((exp.get("conversation") or {}).get("title", "") or "Imported chat")[:120]
    messages = exp.get("messages") or []
    if not isinstance(messages, list) or len(messages) > 200:
        raise HTTPException(422, "messages must be a list of at most 200 items")
    conv = Conversation(user_id=user, title=title)
    db.add(conv)
    db.commit()
    db.refresh(conv)
    for m in messages:
        if not isinstance(m, dict):
            raise HTTPException(422, "each message must be an object")
        role = str(m.get("role", ""))
        content = str(m.get("content", ""))
        if role not in ("user", "assistant", "tool") or not content or len(content) > 4000:
            raise HTTPException(422, "each message needs a valid role and 1-4000 chars of content")
        db.add(ChatMessage(conversation_id=conv.id, role=role, content=content[:4000]))
    db.commit()
    return _assist_conv_out(db, conv)


@app.post("/api/ai/conversations/{cid}/messages")
def api_ai_message(cid: int, body: AIMessageIn, db: Session = Depends(get_db),
                   authorization: str | None = Header(default=None),
                   x_role: str | None = Header(default=None)):
    actor = _assist_actor(authorization, x_role)
    _check_rate(f"ai:{actor}")
    conv = _assist_get_conv(db, cid, actor)
    if _assist_expired(conv):
        raise HTTPException(410, "conversation expired after 24h of inactivity; start a new chat")
    _assist_msg(db, cid, "user", body.content.strip())
    if conv.title == "New conversation":
        conv.title = body.content.strip()[:60] or "New conversation"
        db.commit()
    answer, task_row, refs, engine, followups = _assist_answer(db, conv, body.content.strip(), actor)
    meta = {"model_used": engine, "refs": refs, "followups": followups}
    if task_row is not None:
        meta["task"] = {"id": task_row.id, "type": task_row.task_type,
                        "status": task_row.status,
                        "correlation_id": task_row.correlation_id}
    m = _assist_msg(db, cid, "assistant", answer, meta)
    return {"message": {"id": m.id, "role": "assistant", "content": answer, "meta": meta}}


@app.get("/api/ai/conversations/{cid}/stream")
def api_ai_stream(cid: int, message: str, db: Session = Depends(get_db),
                  authorization: str | None = Header(default=None),
                  x_role: str | None = Header(default=None)):
    """SSE delivery of the assistant answer (EventSource-compatible)."""
    from fastapi.responses import StreamingResponse
    actor = _assist_actor(authorization, x_role)
    _check_rate(f"ai:{actor}")
    if not message or len(message) > 4000:
        raise HTTPException(422, "message must be 1-4000 characters")
    conv = _assist_get_conv(db, cid, actor)
    if _assist_expired(conv):
        raise HTTPException(410, "conversation expired after 24h of inactivity; start a new chat")
    _assist_msg(db, cid, "user", message.strip())
    if conv.title == "New conversation":
        conv.title = message.strip()[:60] or "New conversation"
        db.commit()
    answer, task_row, refs, engine, followups = _assist_answer(db, conv, message.strip(), actor)
    meta = {"model_used": engine, "refs": refs, "followups": followups}
    if task_row is not None:
        meta["task"] = {"id": task_row.id, "type": task_row.task_type,
                        "status": task_row.status,
                        "correlation_id": task_row.correlation_id}
    _assist_msg(db, cid, "assistant", answer, meta)

    def gen():
        for i in range(0, len(answer), 60):
            yield f"data: {json.dumps({'chunk': answer[i:i + 60]})}\n\n"
        yield f"data: {json.dumps({'done': True, 'meta': meta})}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/ai/tasks/{tid}")
def api_ai_task_get(tid: int, db: Session = Depends(get_db),
                    authorization: str | None = Header(default=None),
                    x_role: str | None = Header(default=None)):
    actor = _assist_actor(authorization, x_role)
    task = db.query(AITask).filter(AITask.id == tid).first()
    if not task:
        raise HTTPException(404, "task not found")
    _assist_get_conv(db, task.conversation_id, actor)
    return {"id": task.id, "type": task.task_type, "status": task.status,
            "target": json.loads(task.target_json or "{}"),
            "result": json.loads(task.result_json or "{}"),
            "error": task.error_summary, "correlation_id": task.correlation_id,
            "approved_by": task.approved_by}


@app.post("/api/ai/tasks/{tid}/approve")
def api_ai_task_approve(tid: int, db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None),
                        x_role: str | None = Header(default=None)):
    """Approve and execute a pending task. Role re-checked at execution time."""
    actor = _assist_actor(authorization, x_role)
    task = db.query(AITask).filter(AITask.id == tid).first()
    if not task:
        raise HTTPException(404, "task not found")
    conv = _assist_get_conv(db, task.conversation_id, actor)
    if task.status != "pending_approval":
        raise HTTPException(409, f"task is {task.status}, not pending approval")
    spec = _ASSIST_WRITE_TOOLS.get(task.task_type)
    if not spec:
        raise HTTPException(422, "unknown task type")
    require_role(spec["min_role"], actor)
    task.status = "running"
    task.started_at = time.time()
    task.approved_by = actor
    db.commit()
    try:
        result = _assist_execute_write(db, actor, task)
    except (ValueError, HTTPException) as e:
        task.status = "failed"
        task.error_summary = getattr(e, "detail", str(e))[:500]
        task.completed_at = time.time()
        db.commit()
        _assist_audit(db, actor, "ai_task_failed",
                      f"{task.task_type} corr={task.correlation_id} err={task.error_summary[:200]}")
        _assist_msg(db, conv.id, "tool",
                    f"Task {task.correlation_id} failed: {task.error_summary}",
                    {"task_id": task.id, "status": "failed"})
        raise HTTPException(422, task.error_summary)
    task.status = "completed"
    task.result_json = json.dumps(result)
    task.completed_at = time.time()
    db.commit()
    _assist_audit(db, actor, "ai_task_executed",
                  f"{task.task_type} corr={task.correlation_id} result={json.dumps(result)[:300]}")
    _assist_msg(db, conv.id, "tool",
                f"Task {task.correlation_id} completed: {json.dumps(result)[:500]}",
                {"task_id": task.id, "status": "completed", "result": result})
    return {"id": task.id, "status": "completed", "result": result}


@app.post("/api/ai/tasks/{tid}/cancel")
def api_ai_task_cancel(tid: int, db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None),
                       x_role: str | None = Header(default=None)):
    actor = _assist_actor(authorization, x_role)
    task = db.query(AITask).filter(AITask.id == tid).first()
    if not task:
        raise HTTPException(404, "task not found")
    _assist_get_conv(db, task.conversation_id, actor)
    if task.status != "pending_approval":
        raise HTTPException(409, f"task is {task.status}, cannot cancel")
    task.status = "cancelled"
    task.completed_at = time.time()
    db.commit()
    _assist_audit(db, actor, "ai_task_cancelled",
                  f"{task.task_type} corr={task.correlation_id}")
    return {"id": task.id, "status": "cancelled"}


class ArchImportIn(BaseModel):
    filename: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=1000000)


def _arch_batch_out(b: ArchImportBatch) -> dict:
    return {"id": b.id, "filename": b.filename, "format": b.format,
            "status": b.status, "node_count": b.node_count,
            "edge_count": b.edge_count,
            "warnings": json.loads(b.warnings_json or "[]"),
            "created_at": b.created_at}


@app.post("/api/architecture/import", status_code=201)
def api_arch_import(body: ArchImportIn, db: Session = Depends(get_db),
                    authorization: str | None = Header(default=None),
                    x_role: str | None = Header(default=None)):
    """Parse an architecture upload into a staged preview batch. Nothing is
    committed until POST /imports/{id}/commit."""
    require_role("operator", role_of(authorization, x_role))
    from app.arch_import import service as arch
    try:
        batch = arch.save_preview(db, body.filename, body.content,
                                  role_of(authorization, x_role))
    except ValueError as e:
        raise HTTPException(422, str(e))
    return _arch_batch_out(batch)


@app.get("/api/architecture/imports")
def api_arch_imports(db: Session = Depends(get_db),
                     authorization: str | None = Header(default=None),
                     x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    rows = (db.query(ArchImportBatch).order_by(ArchImportBatch.id.desc()).limit(50).all())
    return [_arch_batch_out(b) for b in rows]


@app.get("/api/architecture/imports/{bid}")
def api_arch_import_get(bid: int, db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None),
                        x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    b = db.query(ArchImportBatch).filter(ArchImportBatch.id == bid).first()
    if not b:
        raise HTTPException(404, "batch not found")
    out = _arch_batch_out(b)
    payload = json.loads(b.payload_json or "{}")
    out["nodes"] = payload.get("nodes", [])
    out["edges"] = payload.get("edges", [])
    return out


@app.post("/api/architecture/imports/{bid}/commit")
def api_arch_import_commit(bid: int, db: Session = Depends(get_db),
                           authorization: str | None = Header(default=None),
                           x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    actor = role_of(authorization, x_role)
    from app.arch_import import service as arch
    try:
        result = arch.commit_batch(db, bid)
    except KeyError:
        raise HTTPException(404, "batch not found")
    except ValueError as e:
        raise HTTPException(409, str(e))
    _assist_audit(db, actor, "arch_import_committed",
                  f"batch={bid} assets+{result['created_assets']}/~{result['reused_assets']} "
                  f"edges+{result['created_edges']}")
    protector.notify_event("import", f"batch {bid} committed")
    return result


@app.post("/api/architecture/imports/{bid}/discard")
def api_arch_import_discard(bid: int, db: Session = Depends(get_db),
                            authorization: str | None = Header(default=None),
                            x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    b = db.query(ArchImportBatch).filter(ArchImportBatch.id == bid).first()
    if not b:
        raise HTTPException(404, "batch not found")
    if b.status != "preview":
        raise HTTPException(409, f"batch is {b.status}")
    b.status = "discarded"
    db.commit()
    return {"id": bid, "status": "discarded"}


class ArchChecksRaiseIn(BaseModel):
    rule_ids: list[str] = Field(default_factory=list)


@app.get("/api/architecture/checks")
def api_arch_checks(db: Session = Depends(get_db)):
    """Preview AR-* structural findings. Read-only: nothing is stored."""
    from app.arch_checks import service as arch_checks
    return arch_checks.preview(db)


@app.post("/api/architecture/checks/raise", status_code=201)
def api_arch_checks_raise(body: ArchChecksRaiseIn | None = None,
                          db: Session = Depends(get_db),
                          authorization: str | None = Header(default=None),
                          x_role: str | None = Header(default=None)):
    """Evaluate AR-* checks and upsert architecture findings (idempotent)."""
    require_role("operator", role_of(authorization, x_role))
    from app.arch_checks import service as arch_checks
    wanted = [r for r in (body.rule_ids if body else []) if str(r).startswith("AR-")]
    try:
        return arch_checks.raise_findings(db, wanted or None, actor=role_of(authorization, x_role))
    except ValueError as e:
        raise HTTPException(422, str(e))


class AttackPathsIn(BaseModel):
    entry_asset_id: int | None = None
    target_asset_id: int | None = None
    max_depth: int = 5
    max_paths: int = 5
    exclude_edge_ids: list[int] = Field(default_factory=list)
    exclude_asset_ids: list[int] = Field(default_factory=list)


class AgentsInvestigateIn(BaseModel):
    kind: str = Field(min_length=1)
    ref: str = ""


@app.get("/api/agents")
def api_agents():
    """The 13-member security team: capabilities, tools, schemas, budgets."""
    from app.agents import registry
    return {"agents": registry.describe()}


@app.get("/api/agents/investigations")
def api_agents_runs(db: Session = Depends(get_db)):
    from app.models.models import AgentRun
    return [{"id": r.id, "kind": r.kind, "ref": r.ref or "", "status": r.status,
             "created_at": r.created_at}
            for r in db.query(AgentRun).order_by(AgentRun.id.desc()).limit(50).all()]


@app.post("/api/agents/investigations", status_code=201)
def api_agents_investigate(body: AgentsInvestigateIn, db: Session = Depends(get_db),
                           authorization: str | None = Header(default=None),
                           x_role: str | None = Header(default=None)):
    """Run a deterministic multi-agent investigation (bounded, synchronous)."""
    require_role("operator", role_of(authorization, x_role))
    from app.agents import router, service as agents
    try:
        router.plan(body.kind)
    except KeyError as e:
        raise HTTPException(422, str(e))
    return agents.run_investigation(db, body.kind, body.ref or "",
                                    actor=role_of(authorization, x_role))


@app.get("/api/agents/investigations/{iid}")
def api_agents_run_one(iid: int, db: Session = Depends(get_db)):
    from app.agents import service as agents
    from app.models.models import AgentRun, AgentTask
    run = db.query(AgentRun).filter(AgentRun.id == iid).first()
    if not run:
        raise HTTPException(404, "investigation not found")
    tasks = db.query(AgentTask).filter(AgentTask.run_id == iid).order_by(AgentTask.id).all()
    return agents._run_out(run, tasks)


@app.post("/api/agents/investigations/{iid}/cancel")
def api_agents_cancel(iid: int, db: Session = Depends(get_db),
                      authorization: str | None = Header(default=None),
                      x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    from app.agents import service as agents
    try:
        return agents.cancel_run(db, iid, actor=role_of(authorization, x_role))
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


class ProposalIn(BaseModel):
    title: str = Field(min_length=1)
    rationale: str = ""


class ProposalChangeIn(BaseModel):
    op: str = Field(min_length=1)
    payload: dict = Field(default_factory=dict)


class ProposalSimulateIn(BaseModel):
    must_block: list[dict] = Field(default_factory=list)
    must_keep: list[dict] = Field(default_factory=list)


class ProposalNoteIn(BaseModel):
    note: str = ""


@app.post("/api/architecture/proposals", status_code=201)
def api_proposal_create(body: ProposalIn, db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None),
                        x_role: str | None = Header(default=None)):
    """Stage an architecture change proposal. Nothing live changes."""
    require_role("operator", role_of(authorization, x_role))
    from app.proposals import service as proposals
    try:
        return proposals.create(db, body.title, body.rationale,
                                actor=role_of(authorization, x_role))
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/api/architecture/proposals")
def api_proposal_list(db: Session = Depends(get_db)):
    from app.models.models import ArchProposal
    from app.proposals import service as proposals
    return [proposals._proposal_out(p, db) for p in
            db.query(ArchProposal).order_by(ArchProposal.id.desc()).limit(50).all()]


@app.get("/api/architecture/proposals/{pid}")
def api_proposal_get(pid: int, db: Session = Depends(get_db)):
    from app.proposals import service as proposals
    try:
        return proposals._proposal_out(proposals._get(db, pid), db)
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post("/api/architecture/proposals/{pid}/changes", status_code=201)
def api_proposal_change(pid: int, body: ProposalChangeIn, db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None),
                        x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    from app.proposals import service as proposals
    try:
        return proposals.add_change(db, pid, body.op, body.payload,
                                    actor=role_of(authorization, x_role))
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.delete("/api/architecture/proposals/{pid}/changes/{cid}")
def api_proposal_change_del(pid: int, cid: int, db: Session = Depends(get_db),
                            authorization: str | None = Header(default=None),
                            x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    from app.proposals import service as proposals
    try:
        return proposals.remove_change(db, pid, cid)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.post("/api/architecture/proposals/{pid}/simulate")
def api_proposal_simulate(pid: int, body: ProposalSimulateIn | None = None,
                          db: Session = Depends(get_db),
                          authorization: str | None = Header(default=None),
                          x_role: str | None = Header(default=None)):
    """Before/after simulation on a snapshot copy. Labels results simulated."""
    require_role("operator", role_of(authorization, x_role))
    from app.proposals import service as proposals
    body = body or ProposalSimulateIn()
    try:
        return proposals.simulate(db, pid, body.must_block, body.must_keep,
                                  actor=role_of(authorization, x_role))
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.post("/api/architecture/proposals/{pid}/approve")
def api_proposal_approve(pid: int, body: ProposalNoteIn | None = None,
                         db: Session = Depends(get_db),
                         authorization: str | None = Header(default=None),
                         x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    from app.proposals import service as proposals
    try:
        return proposals.approve(db, pid, actor=role_of(authorization, x_role),
                                 note=(body.note if body else ""))
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.post("/api/architecture/proposals/{pid}/apply")
def api_proposal_apply(pid: int, db: Session = Depends(get_db),
                       authorization: str | None = Header(default=None),
                       x_role: str | None = Header(default=None)):
    """Apply an approved proposal to live records. Simulated must precede approval."""
    require_role("operator", role_of(authorization, x_role))
    from app.proposals import service as proposals
    try:
        return proposals.apply(db, pid, actor=role_of(authorization, x_role))
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.post("/api/architecture/proposals/{pid}/reject")
def api_proposal_reject(pid: int, body: ProposalNoteIn | None = None,
                        db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None),
                        x_role: str | None = Header(default=None)):
    require_role("operator", role_of(authorization, x_role))
    from app.proposals import service as proposals
    try:
        return proposals.reject(db, pid, actor=role_of(authorization, x_role),
                                note=(body.note if body else ""))
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.post("/api/analysis/attack-paths")
def api_attack_paths(body: AttackPathsIn | None = None, db: Session = Depends(get_db)):
    """Defensive reachability analysis: entry points to high-value assets.

    Read-only and deterministic; recomputed over the live graph on every
    call. Pass exclude_* to compare against a proposed defensive change.
    """
    from app import attack_paths
    body = body or AttackPathsIn()
    try:
        return attack_paths.analyze(
            db, entry_asset_id=body.entry_asset_id, target_asset_id=body.target_asset_id,
            max_depth=body.max_depth, max_paths=body.max_paths,
            exclude_edge_ids=body.exclude_edge_ids, exclude_asset_ids=body.exclude_asset_ids)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/api/architecture/graph")
def api_arch_graph(db: Session = Depends(get_db)):
    """Normalized architecture graph with edge provenance for topology views."""
    assets = db.query(Asset).filter(Asset.retired == 0).all()
    rels = db.query(AssetRelationship).all()
    return {"nodes": [{"id": a.id, "name": a.name, "kind": a.kind,
                       "hostname": a.hostname or "", "zone": a.zone,
                       "status": a.status, "criticality": a.criticality or ""}
                      for a in assets],
            "edges": [{"id": r.id, "source": r.source_id, "target": r.target_id,
                       "rel": r.rel, "provenance": r.provenance or "manual",
                       "confidence": r.confidence or "high"}
                      for r in rels if r.source_type == "asset" and r.target_type == "asset"]}


class DemoResetIn(BaseModel):
    env: str = "a"


@app.post("/api/demo/reset")
def api_reset(body: DemoResetIn | None = None, db: Session = Depends(get_db),
              authorization: str | None = Header(default=None),
              x_role: str | None = Header(default=None)):
    """Replace the demo estate with a reproducible fictional environment.

    Admin-only: it wipes assets, findings, runs and incidents. env a/b/c
    selects the water utility, Cloud SaaS, or Hybrid Enterprise fixture."""
    require_role("admin", role_of(authorization, x_role))
    from app import tenants as _tenants
    if _tenants.get_tenant() != "demo":
        raise HTTPException(403, "demo data reset is only available in the Demo Environment")
    from app.seed import seed
    try:
        return seed((body.env if body else "a"))
    except ValueError as e:
        raise HTTPException(422, str(e))


# ---- frontend static files (single-project Vercel deploy) ----
# build.py compiles the Vite app into frontend/dist. Everything here is
# registered last (and GET-only) so every /api/* route above keeps
# priority for all methods, and unknown non-GET paths still 404 exactly
# as before. Client-side routes (e.g. /findings) fall back to index.html.
# Skipped when dist has not been built (local API-only dev).
_DIST = _Path(__file__).resolve().parents[2] / "frontend" / "dist"
_DIST_INDEX = _DIST / "index.html"
if _DIST_INDEX.is_file():
    from fastapi.responses import FileResponse as _FileResponse
    from fastapi.responses import JSONResponse as _JSONResponse

    _DIST_ROOT = _DIST.resolve()

    def _dist_file(name: str):
        """A file inside dist, or None (blocks path traversal)."""
        try:
            resolved = (_DIST / name).resolve()
        except Exception:
            return None
        if _DIST_ROOT != resolved and _DIST_ROOT not in resolved.parents:
            return None
        return resolved if resolved.is_file() else None

    _ASSETS_DIR = _DIST / "assets"
    if _ASSETS_DIR.is_dir():
        from fastapi.staticfiles import StaticFiles as _StaticFiles
        app.mount("/assets", _StaticFiles(directory=str(_ASSETS_DIR)),
                  name="frontend-assets")

    @app.get("/", include_in_schema=False)
    async def _frontend_index():
        return _FileResponse(str(_DIST_INDEX))

    # All-method catch-all (registered last): GET/HEAD serve the UI,
    # every other method falls through to a JSON 404, exactly as before
    # this block existed. A GET-only route would answer 405 here and
    # break the API's 404 contract for unknown POST/PATCH paths.
    _catchall = app.api_route(
        "/{full_path:path}",
        methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"],
        include_in_schema=False,
    )

    @_catchall
    async def _frontend_spa(request: Request, full_path: str):
        if request.method not in ("GET", "HEAD"):
            raise HTTPException(404, "Not Found")
        # Real root-level files (vite.svg, favicon) serve directly;
        # everything else is a client-side route -> index.html.
        found = _dist_file(full_path)
        if found is not None and found != _DIST_INDEX.resolve():
            return _FileResponse(str(found))
        return _FileResponse(str(_DIST_INDEX))

    @app.exception_handler(404)
    async def _spa_fallback(request: Request, exc: HTTPException):
        path = request.url.path
        detail = getattr(exc, "detail", "Not Found")
        if (request.method in ("GET", "HEAD") and _DIST_INDEX.is_file()
                and not path.startswith("/api") and not path.startswith("/assets")):
            return _FileResponse(str(_DIST_INDEX))
        return _JSONResponse({"detail": detail}, status_code=404)
