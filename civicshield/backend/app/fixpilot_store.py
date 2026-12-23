"""FixPilot remediation plan store + audit log (SQLAlchemy / PostgreSQL).

Stored in the main CivicShield database so plans and audit events survive and
share the PostgreSQL backend used by the rest of the application. Advisory /
simulated only: never touches production systems.
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import Column, Float, Integer, String, Text

try:  # package import (FastAPI app)
    from .database import Base, SessionLocal, engine
except ImportError:  # flat sys.path import in legacy tests
    from database import Base, SessionLocal, engine

_lock = threading.Lock()


class FixPilotPlan(Base):
    __tablename__ = "fixpilot_plans"
    id = Column(String, primary_key=True)
    finding_id = Column(String, nullable=False, default="")
    payload_json = Column(Text, default="{}")
    status = Column(String, default="proposed")
    simulated = Column(Integer, default=0)
    created_at = Column(Float, default=time.time)
    updated_at = Column(Float, default=time.time)


class FixPilotAudit(Base):
    __tablename__ = "fixpilot_audit"
    id = Column(Integer, primary_key=True)
    ts = Column(Float, default=time.time)
    actor = Column(String, default="operator")
    action = Column(String, default="")
    plan_id = Column(String, default="")
    detail = Column(Text, default="")


Base.metadata.create_all(bind=engine)


class PlanRecord(BaseModel):
    id: str = Field(min_length=1)
    finding_id: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    status: str = Field(default="proposed")  # proposed|approved|rejected|simulated|verified
    simulated: bool = False
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


def audit(action: str, plan_id: str, actor: str = "operator",
          detail: str = "", db_path: Any = None) -> None:
    """Append an audit event (db_path kept for backward-compatible callers)."""
    with _lock:
        db = SessionLocal()
        try:
            db.add(FixPilotAudit(ts=time.time(), actor=actor, action=action,
                                 plan_id=plan_id, detail=str(detail or "")))
            db.commit()
        finally:
            db.close()


def save_plan(rec: PlanRecord, db_path: Any = None) -> PlanRecord:
    with _lock:
        db = SessionLocal()
        try:
            row = db.get(FixPilotPlan, rec.id)
            if row is None:
                row = FixPilotPlan(id=rec.id, created_at=rec.created_at)
                db.add(row)
            row.finding_id = rec.finding_id
            row.payload_json = json.dumps(rec.payload)
            row.status = rec.status
            row.simulated = 1 if rec.simulated else 0
            row.updated_at = time.time()
            db.commit()
        finally:
            db.close()
    audit("plan_saved", rec.id, detail=f"status={rec.status}")
    return rec


def get_plan(plan_id: str, db_path: Any = None) -> PlanRecord | None:
    db = SessionLocal()
    try:
        row = db.get(FixPilotPlan, plan_id)
        if row is None:
            return None
        try:
            payload = json.loads(row.payload_json or "{}")
        except (ValueError, TypeError):
            payload = {}
        return PlanRecord(id=row.id, finding_id=row.finding_id or "", payload=payload,
                          status=row.status or "proposed", simulated=bool(row.simulated),
                          created_at=float(row.created_at or 0.0),
                          updated_at=float(row.updated_at or 0.0))
    finally:
        db.close()


def set_status(plan_id: str, status: str, actor: str = "operator",
               detail: str = "", simulated: bool | None = None,
               db_path: Any = None) -> PlanRecord | None:
    with _lock:
        db = SessionLocal()
        try:
            row = db.get(FixPilotPlan, plan_id)
            if row is None:
                return None
            row.status = status
            if simulated is not None:
                row.simulated = 1 if simulated else 0
            row.updated_at = time.time()
            db.commit()
            try:
                payload = json.loads(row.payload_json or "{}")
            except (ValueError, TypeError):
                payload = {}
            rec = PlanRecord(id=row.id, finding_id=row.finding_id or "", payload=payload,
                             status=row.status or status, simulated=bool(row.simulated),
                             created_at=float(row.created_at or 0.0),
                             updated_at=float(row.updated_at or 0.0))
        finally:
            db.close()
    audit(f"plan_{status}", plan_id, actor=actor, detail=detail)
    return rec


def list_audit(plan_id: str | None = None, db_path: Any = None) -> list[dict]:
    db = SessionLocal()
    try:
        q = db.query(FixPilotAudit)
        if plan_id:
            q = q.filter(FixPilotAudit.plan_id == plan_id)
        rows = q.order_by(FixPilotAudit.ts.asc(), FixPilotAudit.id.asc()).all()
        return [{"ts": r.ts, "actor": r.actor, "action": r.action,
                 "plan_id": r.plan_id, "detail": r.detail} for r in rows]
    finally:
        db.close()
