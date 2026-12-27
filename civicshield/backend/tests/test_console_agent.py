"""Bring-your-own-agent console connection: command, token auth, disconnect."""
from __future__ import annotations

import json
import re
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
from app.models.models import AppSetting, AuthSession, User  # noqa: E402

client = TestClient(app)
ADMIN = {"X-Role": "admin"}


def _clear():
    db = SessionLocal()
    try:
        db.query(AppSetting).filter(AppSetting.key == "console_agent.connection").delete()
        db.commit()
    finally:
        db.close()


def _clear_users():
    db = SessionLocal()
    try:
        db.query(AuthSession).delete()
        db.query(User).delete()
        db.commit()
    finally:
        db.close()


def _token(resp):
    match = re.search(r"Bearer (csag_[A-Za-z0-9_\-]+)", resp.json()["command"])
    assert match, resp.text
    return match.group(1)


def test_connect_requires_admin_and_token_is_stored_hashed():
    _clear()
    status = client.get("/api/console-agent/status", headers=ADMIN)
    assert status.status_code == 200
    assert status.json()["state"] == "disconnected"
    assert client.get("/api/console-agent/status", headers={"X-Role": "operator"}).status_code == 403
    assert client.post("/api/console-agent/connect", headers={"X-Role": "operator"}, json={}).status_code == 403

    r = client.post("/api/console-agent/connect", headers=ADMIN,
                    json={"label": "Laptop <agent>", "role": "operator",
                          "public_url": "https://civic.example"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "awaiting" and body["connected"] is False
    assert body["connection"]["label"] == "Laptop agent"
    assert body["connection"]["role"] == "operator"
    assert body["connection"]["token_prefix"].startswith("csag_")
    token = _token(r)
    assert "https://civic.example/api/console-agent/bootstrap" in body["shell"]
    assert body["command"].startswith("Connect to CivicShield")

    # Status never exposes the token, and storage only keeps a hash.
    st = client.get("/api/console-agent/status", headers=ADMIN)
    assert st.status_code == 200
    assert token not in st.text
    assert st.json()["state"] == "awaiting"
    db = SessionLocal()
    try:
        row = db.query(AppSetting).filter(AppSetting.key == "console_agent.connection").first()
        assert row is not None
        assert token not in row.value_json
        saved = json.loads(row.value_json)
        assert saved["token_hash"] and saved["token_hash"] != token
        assert saved["public_url"] == "https://civic.example"
    finally:
        db.close()


def test_agent_token_authenticates_console_takes_over_and_disconnects(monkeypatch):
    _clear()
    _clear_users()
    db = SessionLocal()
    try:
        auth.create_user(db, "agentadmin", "agent-password-123", "admin")
    finally:
        db.close()
    monkeypatch.setenv("CIVICSHIELD_AUTH_MODE", "local")
    login = client.post("/api/auth/login", json={"username": "agentadmin", "password": "agent-password-123"})
    assert login.status_code == 200
    admin_h = {"Authorization": f"Bearer {login.json()['token']}"}

    # Local mode blocks anonymous API calls.
    assert client.get("/api/me").status_code == 401

    r = client.post("/api/console-agent/connect", headers=admin_h,
                    json={"label": "Claude Code", "role": "operator",
                          "public_url": "https://civic.example"})
    assert r.status_code == 200, r.text
    token = _token(r)
    agent_h = {"Authorization": f"Bearer {token}", "X-Tenant": "live"}

    me = client.get("/api/me", headers=agent_h)
    assert me.status_code == 200
    assert me.json()["username"] == "agent:Claude Code"
    assert me.json()["role"] == "operator"
    assert me.json()["demo"] is False

    # A demo role header cannot escalate an agent token.
    me2 = client.get("/api/me", headers={**agent_h, "X-Role": "admin"})
    assert me2.json()["role"] == "operator"

    manual = client.get("/api/console-agent/bootstrap", headers=agent_h)
    assert manual.status_code == 200
    assert "text/markdown" in manual.headers["content-type"]
    text = manual.text
    assert "take over the console" in text.lower()
    assert "https://civic.example" in text
    assert "Claude Code" in text
    assert "X-Tenant: live" in text
    assert token not in text  # the token is never echoed back

    assert client.get("/api/assets", headers=agent_h).status_code == 200
    assert client.get("/api/console-agent/status", headers=agent_h).status_code == 403

    hb = client.post("/api/console-agent/heartbeat", headers=agent_h,
                     json={"activity": "Triaged incident #1"})
    assert hb.status_code == 200 and hb.json()["ok"] is True
    st = client.get("/api/console-agent/status", headers=admin_h).json()
    assert st["state"] == "connected" and st["connected"] is True
    assert st["connection"]["last_activity"] == "Triaged incident #1"
    assert st["connection"]["request_count"] >= 1
    assert st["connection"]["heartbeats"] == 1

    out = client.post("/api/console-agent/disconnect", headers=admin_h)
    assert out.status_code == 200
    assert out.json()["state"] == "disconnected"
    assert out.json()["connection"]["revoked"] is True
    assert client.get("/api/me", headers=agent_h).status_code == 401
    assert client.get("/api/console-agent/bootstrap", headers=agent_h).status_code == 401
    # Idempotent.
    assert client.post("/api/console-agent/disconnect", headers=admin_h).status_code == 200


def test_rotation_revokes_previous_token_and_validation(monkeypatch):
    _clear()
    bad = client.post("/api/console-agent/connect", headers=ADMIN, json={"role": "root"})
    assert bad.status_code == 422

    first = client.post("/api/console-agent/connect", headers=ADMIN,
                        json={"label": "Agent A", "role": "viewer",
                              "public_url": "https://civic.example"})
    assert first.status_code == 200
    first_token = _token(first)
    second = client.post("/api/console-agent/connect", headers=ADMIN,
                         json={"label": "Agent B", "role": "admin",
                               "public_url": "https://civic.example"})
    assert second.status_code == 200
    second_token = _token(second)
    assert second.json()["rotated"] is True and second_token != first_token
    assert second.json()["connection"]["role"] == "admin"

    assert client.get("/api/console-agent/bootstrap",
                      headers={"Authorization": f"Bearer {first_token}"}).status_code == 403
    assert client.get("/api/console-agent/bootstrap",
                      headers={"Authorization": f"Bearer {second_token}"}).status_code == 200
    _clear()
