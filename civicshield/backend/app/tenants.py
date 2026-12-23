"""Tenant registry and request-scoped tenant selection.

Two tenants ship with CivicShield:

  live : the primary environment. Its tables live in the default PostgreSQL
         `public` schema (unchanged from the single-tenant deployment).
  demo : an isolated sandbox. Its tables live in the `tenant_demo` schema and
         are seeded with the fictional demo estate on first start.

Request selection is via the `X-Tenant` header (or `?tenant=` query param).
The SQLAlchemy engine sets PostgreSQL `search_path` on connection checkout so
existing unqualified queries automatically target the selected tenant schema.
SQLite test databases ignore tenancy (single default tenant).
"""
from __future__ import annotations

import os
from contextvars import ContextVar
from typing import Dict, List

TENANTS: Dict[str, dict] = {
    "live": {
        "id": "live",
        "name": "Live Environment",
        "description": "Primary security operations environment",
        "environment": "live",
        "schema": "public",
    },
    "demo": {
        "id": "demo",
        "name": "Demo Environment",
        "description": "Isolated sandbox with seeded demo data",
        "environment": "demo",
        "schema": "tenant_demo",
    },
}
DEFAULT_TENANT = "live"
_current: ContextVar[str] = ContextVar("cs_tenant", default=DEFAULT_TENANT)


def resolve_tenant(value: str | None) -> str:
    name = str(value or "").strip().lower()
    return name if name in TENANTS else DEFAULT_TENANT


def get_tenant() -> str:
    value = _current.get()
    return value if value in TENANTS else DEFAULT_TENANT


def set_tenant(name: str | None):
    return _current.set(resolve_tenant(name))


def reset_tenant(token) -> None:
    _current.reset(token)


def tenant_schema(name: str | None = None) -> str:
    key = get_tenant() if name is None else resolve_tenant(name)
    return TENANTS[key]["schema"]


def list_tenants() -> List[dict]:
    return [
        {
            "id": key,
            "name": value["name"],
            "description": value["description"],
            "environment": value["environment"],
        }
        for key, value in TENANTS.items()
    ]


def ensure_demo_tenant() -> dict | None:
    """Create and seed the isolated demo schema on PostgreSQL (idempotent)."""
    from sqlalchemy import text

    from app.database import Base, SessionLocal, engine

    if engine.dialect.name != "postgresql":
        return None
    schema = TENANTS["demo"]["schema"]
    with engine.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{schema}"'))

    token = set_tenant("demo")
    try:
        Base.metadata.create_all(bind=engine)
        try:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE assets ADD COLUMN IF NOT EXISTS ip_address TEXT DEFAULT ''"))
                conn.execute(text("ALTER TABLE assets ADD COLUMN IF NOT EXISTS mac_address TEXT DEFAULT ''"))
        except Exception:
            pass
        from app.models.models import Asset

        db = SessionLocal()
        try:
            empty = db.query(Asset).count() == 0
        finally:
            db.close()
        seeded = False
        if empty:
            from app.seed import seed

            seed(os.getenv("CIVICSHIELD_DEMO_SEED_ENV", "a"))
            seeded = True
        try:
            from app import auth as _auth
            from app import governance as _gov

            db = SessionLocal()
            try:
                _auth.bootstrap_admin(db)
                _gov.backfill_audit_chain(db)
            finally:
                db.close()
        except Exception:
            pass
        return {"tenant": "demo", "schema": schema, "seeded": seeded}
    finally:
        reset_tenant(token)
