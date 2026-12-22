"""Serverless file writes must target a writable directory.

On Vercel only /tmp is writable; the package-data defaults
(backend/data/...) raise on any write and turn AI/remediation endpoints
into HTTP 500s. These tests pin the env override behavior.
"""
from pathlib import Path

from app import database
from app import fixpilot_store
from app import vuln_intel
from app import web_context


def test_fixpilot_db_default_is_package_data(monkeypatch):
    monkeypatch.delenv("CIVICSHIELD_DATA_DIR", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    path = fixpilot_store.default_db_path()
    assert path.name == "fixpilot.db"
    assert path.parent.name == "data"


def test_fixpilot_db_vercel_uses_tmp(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.delenv("CIVICSHIELD_DATA_DIR", raising=False)
    assert fixpilot_store.default_db_path() == Path("/tmp/fixpilot.db")


def test_fixpilot_db_data_dir_override(monkeypatch, tmp_path):
    monkeypatch.setenv("CIVICSHIELD_DATA_DIR", str(tmp_path))
    assert fixpilot_store.default_db_path() == tmp_path / "fixpilot.db"


def test_fixpilot_roundtrip_on_writable_path(monkeypatch, tmp_path):
    monkeypatch.setattr(fixpilot_store, "DB_PATH", tmp_path / "fp.db")
    rec = fixpilot_store.PlanRecord(id="p1", finding_id="F-1", payload={"a": 1})
    fixpilot_store.save_plan(rec)
    assert fixpilot_store.get_plan("p1").payload == {"a": 1}


def test_osv_cache_vercel_uses_tmp(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.delenv("CIVICSHIELD_DATA_DIR", raising=False)
    assert vuln_intel.default_cache_path() == Path("/tmp/osv_cache.json")


def test_osv_cache_data_dir_override(monkeypatch, tmp_path):
    monkeypatch.setenv("CIVICSHIELD_DATA_DIR", str(tmp_path))
    assert vuln_intel.default_cache_path() == tmp_path / "osv_cache.json"


def test_web_context_cache_data_dir_and_vercel(monkeypatch, tmp_path):
    monkeypatch.delenv("CIVICSHIELD_DATA_DIR", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    assert web_context.default_cache_path().name == "web_context_cache.json"
    monkeypatch.setenv("CIVICSHIELD_DATA_DIR", str(tmp_path))
    assert web_context.default_cache_path() == tmp_path / "web_context_cache.json"
    monkeypatch.delenv("CIVICSHIELD_DATA_DIR", raising=False)
    monkeypatch.setenv("VERCEL", "1")
    assert web_context.default_cache_path() == Path("/tmp/web_context_cache.json")


def test_database_default_url_data_dir_override(monkeypatch, tmp_path):
    data = tmp_path / "data"
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.setenv("CIVICSHIELD_DATA_DIR", str(data))
    url = database._default_url()
    assert url.startswith("sqlite:///")
    assert url.endswith("/civicshield.db")
    assert data.is_dir()
