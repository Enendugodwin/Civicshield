"""Deployment paths and file caches must be writable / configurable.

The database defaults to PostgreSQL (psycopg); SQLite is only an explicit
test override. Runtime file caches still honour CIVICSHIELD_DATA_DIR / VERCEL.
"""
from pathlib import Path

from app import database
from app import fixpilot_store
from app import vuln_intel
from app import web_context


def test_database_default_is_postgresql(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    url = database._default_url()
    assert url.startswith("postgresql+psycopg://")


def test_database_explicit_url_wins(monkeypatch, tmp_path):
    url = "postgresql+psycopg://user:pass@db.example:5432/civicshield"
    monkeypatch.setenv("DATABASE_URL", url)
    assert database._default_url() == url


def test_fixpilot_store_roundtrip_uses_main_database():
    rec = fixpilot_store.PlanRecord(id="test-pg-roundtrip", finding_id="F-1", payload={"a": 1})
    fixpilot_store.save_plan(rec)
    loaded = fixpilot_store.get_plan("test-pg-roundtrip")
    assert loaded is not None and loaded.payload == {"a": 1}
    assert any(e["plan_id"] == "test-pg-roundtrip" for e in fixpilot_store.list_audit("test-pg-roundtrip"))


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
