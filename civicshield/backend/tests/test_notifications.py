"""Notification settings API, secret masking, channel test, and dispatch hooks."""
from __future__ import annotations

import time

from fastapi.testclient import TestClient

from app import notifications
from app.database import SessionLocal
from app.main import app
from app.models.models import AppSetting

client = TestClient(app)
ADMIN = {"X-Role": "admin", "X-User": "alice"}
VIEWER = {"X-Role": "viewer", "X-User": "carol"}


def _clear_notifications():
    db = SessionLocal()
    try:
        db.query(AppSetting).filter(AppSetting.key.like("notifications.%")).delete(
            synchronize_session=False)
        db.commit()
    finally:
        db.close()


def setup_function(_):
    _clear_notifications()


def teardown_function(_):
    _clear_notifications()


def test_notification_settings_defaults_and_admin_gate():
    denied = client.get("/api/notifications/settings", headers=VIEWER)
    assert denied.status_code == 403
    res = client.get("/api/notifications/settings", headers=ADMIN)
    assert res.status_code == 200
    d = res.json()
    assert d["email"]["enabled"] is False
    assert d["email"]["port"] == 587
    assert d["email"]["password_set"] is False and "password" not in d["email"]
    assert d["sms"]["provider"] == "twilio"
    assert d["sms"]["auth_token_set"] is False and "auth_token" not in d["sms"]
    assert d["webhook"]["enabled"] is False and d["webhook"]["secret_set"] is False
    assert "secret" not in d["webhook"]
    assert set(d["events"]) == {"incident_created", "incident_update", "high_critical", "pending_actions", "auto_actions"}
    assert d["configured"] == {"email": False, "sms": False, "webhook": False}
    assert client.patch("/api/notifications/settings", headers=VIEWER, json={}).status_code == 403


def test_notification_settings_update_masking_and_validation():
    res = client.patch("/api/notifications/settings", headers=ADMIN, json={
        "email": {"enabled": True, "host": "smtp.example.org", "port": 587,
                  "username": "mailer", "password": "smtp-secret",
                  "from_address": "soc@example.org",
                  "to": "soc@example.org, oncall@example.org", "security": "starttls"},
        "sms": {"enabled": True, "provider": "twilio", "account_sid": "AC123",
                "auth_token": "twilio-secret", "from_number": "+15550001111",
                "to": "+15550002222"},
        "webhook": {"enabled": True, "url": "https://hooks.example.org/alert",
                    "secret": "hook-secret"},
        "events": {"high_critical": False, "auto_actions": True, "incident_update": True},
    })
    assert res.status_code == 200, res.text
    d = res.json()
    assert d["email"]["password_set"] is True and "password" not in d["email"]
    assert d["email"]["to"] == ["soc@example.org", "oncall@example.org"]
    assert d["sms"]["auth_token_set"] is True and "auth_token" not in d["sms"]
    assert d["webhook"]["secret_set"] is True and "secret" not in d["webhook"]
    assert d["webhook"]["url"] == "https://hooks.example.org/alert"
    assert d["events"]["high_critical"] is False and d["events"]["incident_update"] is True
    assert d["configured"] == {"email": True, "sms": True, "webhook": True}
    assert "smtp-secret" not in res.text and "twilio-secret" not in res.text and "hook-secret" not in res.text

    # Saving with blank secrets preserves existing credentials.
    kept = client.patch("/api/notifications/settings", headers=ADMIN, json={
        "email": {"password": "", "to": "only@example.org"},
        "sms": {"auth_token": ""},
        "webhook": {"secret": ""},
    }).json()
    assert kept["email"]["password_set"] is True
    assert kept["sms"]["auth_token_set"] is True
    assert kept["webhook"]["secret_set"] is True
    assert kept["email"]["to"] == ["only@example.org"]

    # Explicit clear removes secret flags.
    cleared = client.patch("/api/notifications/settings", headers=ADMIN, json={
        "email": {"clear_password": True}, "sms": {"enabled": False, "clear_auth_token": True},
        "webhook": {"enabled": False, "clear_secret": True},
    }).json()
    assert cleared["email"]["password_set"] is False
    assert cleared["sms"]["auth_token_set"] is False
    assert cleared["webhook"]["secret_set"] is False

    # Validation errors.
    assert client.patch("/api/notifications/settings", headers=ADMIN,
                        json={"email": {"port": 0}}).status_code == 422
    assert client.patch("/api/notifications/settings", headers=ADMIN,
                        json={"email": {"enabled": True, "host": ""}}).status_code == 422
    assert client.patch("/api/notifications/settings", headers=ADMIN,
                        json={"sms": {"provider": "carrier-pigeon"}}).status_code == 422
    assert client.patch("/api/notifications/settings", headers=ADMIN,
                        json={"sms": {"enabled": True, "auth_token": ""}}).status_code == 422
    assert client.patch("/api/notifications/settings", headers=ADMIN,
                        json={"webhook": {"enabled": True, "url": "ftp://bad"}}).status_code == 422
    assert client.patch("/api/notifications/settings", headers=ADMIN,
                        json={"webhook": {"enabled": True, "url": ""}}).status_code == 422

    audit = client.get("/api/audit", headers=ADMIN).json()
    actions = {a.get("action") for a in (audit.get("items", audit) if isinstance(audit, dict) else audit)}
    assert "notifications.settings.updated" in actions


def test_notification_channel_test_endpoint(monkeypatch):
    calls = []
    monkeypatch.setattr(notifications, "send_email",
                        lambda cfg, subject, body: (calls.append(("email", subject, body)) or
                                                    {"ok": True, "detail": "fake email sent"}))
    monkeypatch.setattr(notifications, "send_sms",
                        lambda cfg, body: (calls.append(("sms", body)) or
                                           {"ok": True, "detail": "fake sms sent"}))
    monkeypatch.setattr(notifications, "send_webhook",
                        lambda cfg, event, subject, body, severity="": (
                            calls.append(("webhook", event, subject)) or
                            {"ok": True, "detail": "fake webhook sent"}))
    email = client.post("/api/notifications/test", headers=ADMIN,
                        json={"channel": "email", "message": "hello email"})
    assert email.status_code == 200 and email.json()["ok"] is True
    assert email.json()["detail"] == "fake email sent"
    sms = client.post("/api/notifications/test", headers=ADMIN,
                      json={"channel": "sms", "message": "hello sms"})
    assert sms.status_code == 200 and sms.json()["ok"] is True
    hook = client.post("/api/notifications/test", headers=ADMIN,
                       json={"channel": "webhook", "message": "hello hook"})
    assert hook.status_code == 200 and hook.json()["ok"] is True
    assert [c[0] for c in calls] == ["email", "sms", "webhook"]
    assert client.post("/api/notifications/test", headers=ADMIN,
                       json={"channel": "pager"}).status_code == 422
    assert client.post("/api/notifications/test", headers=VIEWER,
                       json={"channel": "email"}).status_code == 403


def test_should_send_event_rules():
    events = {"incident_created": False, "incident_update": True, "high_critical": True,
              "pending_actions": True, "auto_actions": False}
    assert notifications._should_send(events, "incident_created", "high") is True
    assert notifications._should_send(events, "incident_created", "critical") is True
    assert notifications._should_send(events, "incident_created", "medium") is False
    assert notifications._should_send(events, "incident_update", "high") is True
    assert notifications._should_send(events, "incident_update", "medium") is False
    assert notifications._should_send(events, "pending_action", "low") is True
    assert notifications._should_send(events, "auto_action", "high") is False


def test_incident_creation_dispatches_notification(monkeypatch):
    calls = []
    monkeypatch.setattr(notifications, "dispatch",
                        lambda db, event, subject, body, severity="": (calls.append(
                            {"event": event, "subject": subject, "body": body, "severity": severity}) or True))
    now = time.time()
    events = [{"ts": now - 2 + i * 0.1, "source": "console", "category": "auth",
               "action": "console_login_failed", "outcome": "failure", "severity": "medium",
               "username": "admin", "src_ip": "203.0.113.88",
               "message": "Failed login from 203.0.113.88"} for i in range(6)]
    res = client.post("/api/aidr/events/ingest", headers={"X-Role": "operator", "X-User": "bob"},
                      json={"events": events})
    assert res.status_code == 201, res.text
    incident_calls = [c for c in calls if c["event"] == "incident_created"]
    assert incident_calls
    assert "incident" in incident_calls[0]["subject"].lower()
    assert incident_calls[0]["severity"] in ("high", "critical")
    from app.aidr.models import SecurityEvent
    from app.models.models import Incident, IncidentEvent
    db = SessionLocal()
    try:
        for ev in db.query(SecurityEvent).filter(SecurityEvent.src_ip == "203.0.113.88").all():
            if ev.incident_id:
                db.query(IncidentEvent).filter(IncidentEvent.incident_id == ev.incident_id).delete(synchronize_session=False)
                inc = db.get(Incident, ev.incident_id)
                if inc is not None:
                    db.delete(inc)
            db.delete(ev)
        db.commit()
    finally:
        db.close()
