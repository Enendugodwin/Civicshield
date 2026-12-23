"""Database engine + session factory (PostgreSQL via psycopg by default).

SQLite is supported only when DATABASE_URL is explicitly set to a sqlite URL
(used by the unit tests); production and Docker deployments use PostgreSQL.
"""

from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker
import os

DEFAULT_POSTGRES_URL = "postgresql+psycopg://civicshield:civicshield@localhost:5432/civicshield"


def _default_url() -> str:
    if os.getenv("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    return DEFAULT_POSTGRES_URL


DATABASE_URL = _default_url()

# check_same_thread is a SQLite/pysqlite-only driver arg; Postgres drivers
# reject it, so only pass it for explicitly configured SQLite test URLs.
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
_engine_kwargs = {"connect_args": connect_args, "pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    # SQLite-only pool args: default pool works across threads with
    # check_same_thread=False; keep behaviour unchanged for tests.
    _engine_kwargs = {"connect_args": connect_args}

engine = create_engine(DATABASE_URL, **_engine_kwargs)


# Multi-tenant routing: select the PostgreSQL schema per checkout from the
# request-scoped tenant. `live` uses public; `demo` uses tenant_demo.
if not DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "checkout")
    def _apply_tenant_search_path(dbapi_connection, connection_record, connection_proxy):
        try:
            from app.tenants import tenant_schema
            schema = tenant_schema().replace('"', "")
            cursor = dbapi_connection.cursor()
            cursor.execute(f'SET search_path TO "{schema}"')
            cursor.close()
        except Exception:
            pass
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
