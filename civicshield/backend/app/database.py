"""SQLite engine + session factory. Minimal; single shared file DB."""

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
import os
from pathlib import Path


def _default_url() -> str:
    if os.getenv("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    data_dir = os.getenv("CIVICSHIELD_DATA_DIR")
    if data_dir:
        # Keep the database beside the other runtime data (Docker volume,
        # custom layouts). Absolute paths need four slashes on POSIX and
        # three on Windows; Path.as_posix() handles both.
        path = Path(data_dir).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True)
        return "sqlite:///" + (path / "civicshield.db").as_posix()
    if os.getenv("VERCEL"):
        # Serverless functions have a read-only filesystem except /tmp,
        # which survives only while the instance is warm. Data resets on
        # cold starts/redeploys; point DATABASE_URL at Postgres for durable
        # storage (see DEPLOY_VERCEL.md).
        return "sqlite:////tmp/civicshield.db"
    return "sqlite:///./civicshield.db"


DATABASE_URL = _default_url()

# check_same_thread is a SQLite/pysqlite-only driver arg; Postgres drivers
# reject it, so only pass it for SQLite URLs.
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
