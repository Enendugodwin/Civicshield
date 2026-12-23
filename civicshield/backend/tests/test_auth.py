"""Authentication/RBAC tests: passwords, sessions, local-mode middleware, users."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

_ROOT = Path(__file__).resolve().parents[2]
for _p in (_ROOT, _ROOT / "backend"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from app.main import app  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app import auth  # noqa: E402
from app.models.models import AuthSession, User  # noqa: E402

client = TestClient(app)
ADMIN = {"X-Role": "admin"}


def _clean_users():
    db = SessionLocal()
    try:
        db.query(AuthSession).delete()
        db.query(User).delete()
        db.commit()
    finally:
        db.close()


def test_password_hashing_and_verification():
    h = auth.hash_password("correct horse battery")
    assert h.startswith("pbkdf2_sha256$") and "correct horse" not in h
    assert auth.verify_password("correct horse battery", h) is True
    assert auth.verify_password("wrong password", h) is False
    try:
        auth.hash_password("short")
        raise AssertionError("short password must fail")
    except ValueError:
        pass


def test_bootstrap_admin_creates_user_once(monkeypatch):
    monkeypatch.setenv("CIVICSHIELD_ADMIN_USER", "rootadmin")
    monkeypatch.setenv("CIVICSHIELD_ADMIN_PASSWORD", "bootstrap-pass-123")
    _clean_users()
    db = SessionLocal()
    try:
        u = auth.bootstrap_admin(db)
        assert u is not None and u.role == "admin" and u.username == "rootadmin"
        assert auth.bootstrap_admin(db) is None  # never overwrites existing users
        assert auth.authenticate(db, "rootadmin", "bootstrap-pass-123") is not None
        assert auth.authenticate(db, "rootadmin", "nope") is None
    finally:
        db.close()


def test_login_logout_and_revocation_in_local_mode(monkeypatch):
    _clean_users()
    db = SessionLocal()
    try:
        auth.create_user(db, "alice", "alice-password", "admin")
        auth.create_user(db, "bob", "bob-password", "operator")
    finally:
        db.close()
    monkeypatch.setenv("CIVICSHIELD_AUTH_MODE", "local")
    # unauthenticated /api request blocked, headers cannot bypass
    assert client.get("/api/assets", headers=ADMIN).status_code == 401
    assert client.get("/api/auth/status").status_code == 200
    assert client.get("/api/auth/status").json()["auth_mode"] == "local"
    # invalid login
    assert client.post("/api/auth/login", json={"username": "alice", "password": "bad"}).status_code == 401
    # valid login returns token
    r = client.post("/api/auth/login", json={"username": "alice", "password": "alice-password"})
    assert r.status_code == 200
    token = r.json()["token"]
    assert r.json()["role"] == "admin"
    auth_headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/assets", headers=auth_headers).status_code == 200
    me = client.get("/api/me", headers=auth_headers)
    assert me.status_code == 200 and me.json()["username"] == "alice" and me.json()["demo"] is False
    # operator token cannot access admin user management
    rb = client.post("/api/auth/login", json={"username": "bob", "password": "bob-password"})
    bob_headers = {"Authorization": f"Bearer {rb.json()['token']}"}
    assert client.get("/api/auth/users", headers=bob_headers).status_code == 403
    assert client.get("/api/auth/users", headers=auth_headers).status_code == 200
    # admin can create a user
    created = client.post("/api/auth/users", json={"username": "carol", "password": "carol-password", "role": "viewer"},
                          headers=auth_headers)
    assert created.status_code == 201 and created.json()["role"] == "viewer"
    # logout revokes the token immediately
    assert client.post("/api/auth/logout", headers=bob_headers).status_code == 200
    assert client.get("/api/assets", headers=bob_headers).status_code == 401
    # viewer cannot write
    rc = client.post("/api/auth/login", json={"username": "carol", "password": "carol-password"})
    carol_headers = {"Authorization": f"Bearer {rc.json()['token']}"}
    assert client.post("/api/assets", json={"name": "X", "kind": "server"}, headers=carol_headers).status_code == 403


def test_demo_mode_still_accepts_role_header(monkeypatch):
    monkeypatch.setenv("CIVICSHIELD_AUTH_MODE", "demo")
    assert client.get("/api/assets", headers={"X-Role": "viewer"}).status_code == 200
    assert client.post("/api/assets", json={"name": "Demo Blocked", "kind": "server"},
                       headers={"X-Role": "viewer"}).status_code == 403
