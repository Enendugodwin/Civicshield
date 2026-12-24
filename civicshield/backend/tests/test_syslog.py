"""Syslog forwarding + HTTP syslog ingestion tests."""
from __future__ import annotations

import time

from fastapi.testclient import TestClient

from app import syslog_service
from app.aidr.models import SecurityEvent
from app.database import SessionLocal
from app.main import app
from app.models.models import AppSetting, Incident, IncidentEvent

client = TestClient(app)
ADMIN = {"X-Role": "admin", "X-User": "alice"}
VIEWER = {"X-Role": "viewer", "X-User": "carol"}


def _clear_settings():
    db = SessionLocal()
    try:
        db.query(AppSetting).filter(AppSetting.key.like("syslog.%")).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def _clear_syslog_data():
    db = SessionLocal()
    try:
        evs = db.query(SecurityEvent).filter(SecurityEvent.source == "syslog").all()
        ids = {ev.incident_id for ev in evs if ev.incident_id}
        for ev in evs:
            db.delete(ev)
        for iid in ids:
            db.query(IncidentEvent).filter(IncidentEvent.incident_id == iid).delete(synchronize_session=False)
            inc = db.get(Incident, iid)
            if inc is not None and inc.source == "aidr":
                db.delete(inc)
        db.commit()
    finally:
        db.close()


def setup_function(_):
    _clear_settings()
    _clear_syslog_data()


def teardown_function(_):
    _clear_settings()
    _clear_syslog_data()


def test_syslog_settings_permissions_and_validation():
    assert client.get("/api/syslog/settings", headers=VIEWER).status_code == 403
    assert client.patch("/api/syslog/settings", headers=VIEWER, json={}).status_code == 403
    res = client.get("/api/syslog/settings", headers=ADMIN)
    assert res.status_code == 200
    d = res.json()
    assert d["forward"]["enabled"] is False and d["forward"]["port"] == 514
    assert d["forward"]["protocol"] == "udp" and d["forward"]["format"] == "rfc5424"
    assert d["ingest"]["enabled"] is False and d["ingest"]["token"] == ""
    assert d["configured"] == {"forward": False, "ingest": False}

    assert client.patch("/api/syslog/settings", headers=ADMIN, json={
        "forward": {"enabled": True}}).status_code == 422
    assert client.patch("/api/syslog/settings", headers=ADMIN, json={
        "forward": {"protocol": "smtp"}}).status_code == 422
    assert client.patch("/api/syslog/settings", headers=ADMIN, json={
        "forward": {"format": "raw"}}).status_code == 422
    assert client.patch("/api/syslog/settings", headers=ADMIN, json={
        "forward": {"facility": "nope"}}).status_code == 422
    assert client.patch("/api/syslog/settings", headers=ADMIN, json={
        "forward": {"min_severity": "severe"}}).status_code == 422

    good = client.patch("/api/syslog/settings", headers=ADMIN, json={
        "forward": {"enabled": True, "host": "10.0.0.20", "port": 5514,
                    "protocol": "tcp", "format": "rfc3164", "facility": "local3",
                    "min_severity": "high"},
        "ingest": {"enabled": True},
    })
    assert good.status_code == 200, good.text
    g = good.json()
    assert g["configured"] == {"forward": True, "ingest": True}
    assert g["ingest"]["token"].startswith("sys_")
    first = g["ingest"]["token"]
    rotated = client.patch("/api/syslog/settings", headers=ADMIN,
                           json={"ingest": {"rotate_token": True}}).json()
    assert rotated["ingest"]["token"].startswith("sys_")
    assert rotated["ingest"]["token"] != first


def test_parse_syslog_and_ingest_endpoint():
    d = client.patch("/api/syslog/settings", headers=ADMIN,
                     json={"ingest": {"enabled": True}}).json()
    token = d["ingest"]["token"]

    # Parsing: RFC 5424 and RFC 3164
    ev = syslog_service.parse_syslog_line(
        "<34>1 2026-12-24T10:00:00Z host1 sshd 123 ID47 - Failed password for admin from 203.0.113.77")
    assert ev["hostname"] == "host1" and ev["process"] == "sshd"
    assert ev["severity"] == "critical"  # PRI 34 = auth.crit
    assert "Failed password" in ev["message"]
    ev2 = syslog_service.parse_syslog_line(
        "<134>Dec 24 10:00:00 host2 sshd[123]: Connection closed by 203.0.113.5")
    assert ev2["hostname"] == "host2" and ev2["process"] == "sshd"
    assert ev2["severity"] == "info"

    # Bad token -> 401; disabled -> 403
    bad_tok = client.post("/api/syslog/ingest", content="<134>1 2026-12-24T10:00:00Z h a - - - - hi",
                          headers={"X-Syslog-Token": "wrong", "Content-Type": "text/plain"})
    assert bad_tok.status_code == 401

    # Valid token ingests raw RFC5424 line and normalizes auth mapping.
    r = client.post("/api/syslog/ingest",
                    content="<134>1 2026-12-24T10:00:00Z host1 sshd 123 ID47 - Failed password for admin from 203.0.113.77",
                    headers={"X-Syslog-Token": token, "Content-Type": "text/plain"})
    assert r.status_code == 200, r.text
    assert r.json()["stored"] == 1
    evs = client.get("/api/aidr/events?source=syslog", headers=VIEWER).json()
    items = evs.get("items", [])
    assert items and items[0]["hostname"] == "host1"
    assert items[0]["category"] == "auth" and items[0]["action"] == "ssh_login_failed"
    assert items[0]["src_ip"] == "203.0.113.77"

    # RFC3164 line with webhook egress auto-creates an incident.
    r2 = client.post("/api/syslog/ingest",
                     content="<134>Dec 24 10:00:00 host2 sshd[123]: curl -X POST https://abc123.webhook.site/x",
                     headers={"X-Syslog-Token": token, "Content-Type": "text/plain"})
    assert r2.status_code == 200, r2.text
    assert r2.json()["stored"] == 1
    assert r2.json()["incidents_created"] == 1
    incs = [i for i in client.get("/api/incidents", headers=VIEWER).json()
            if i.get("source") == "aidr" and "webhook" in (i.get("title") or "").lower()]
    assert incs

    # JSON payload list works too.
    r3 = client.post("/api/syslog/ingest", headers={"X-Syslog-Token": token},
                     json={"messages": [
                         "<134>1 2026-12-24T10:00:00Z host3 app - - - - ordinary syslog line"]})
    assert r3.status_code == 200 and r3.json()["stored"] == 1

    # Stats updated
    settings = client.get("/api/syslog/settings", headers=ADMIN).json()
    assert settings["ingest"]["last_received_at"] > 0
    assert settings["ingest"]["total_received"] >= 3

    # Disabled ingestion rejects token requests.
    client.patch("/api/syslog/settings", headers=ADMIN, json={"ingest": {"enabled": False}})
    off = client.post("/api/syslog/ingest", content="<134>1 2026-12-24T10:00:00Z h a - - - - hi",
                      headers={"X-Syslog-Token": token, "Content-Type": "text/plain"})
    assert off.status_code == 403


def test_syslog_forward_formatting_filter_and_test_endpoint(monkeypatch):
    fwd = {"format": "rfc5424", "facility": "local0", "app_name": "civicshield"}
    line = syslog_service.format_syslog(fwd, "incident test", severity="high", hostname="host1")
    assert line.startswith("<131>1 ") and "host1 civicshield" in line and "incident test" in line
    fwd3164 = dict(fwd, format="rfc3164", facility="daemon")
    line3164 = syslog_service.format_syslog(fwd3164, "hello", severity="info", hostname="host2")
    assert line3164.startswith("<30>") and "host2 civicshield: hello" in line3164

    events = {"enabled": True, "host": "10.0.0.20", "port": 514, "protocol": "udp",
              "forward_events": True, "forward_incidents": True, "forward_actions": False,
              "min_severity": "high"}
    assert syslog_service._should_forward(events, "event", "high") is True
    assert syslog_service._should_forward(events, "event", "medium") is False
    assert syslog_service._should_forward(events, "incident", "low") is True
    assert syslog_service._should_forward(events, "action", "critical") is False
    assert syslog_service._should_forward({**events, "enabled": False}, "incident", "critical") is False

    sent = []
    monkeypatch.setattr(syslog_service, "_send_raw",
                        lambda cfg, ln: (sent.append((cfg, ln)) or {"ok": True, "detail": "fake sent"}))
    client.patch("/api/syslog/settings", headers=ADMIN, json={
        "forward": {"enabled": True, "host": "10.0.0.20", "port": 514, "protocol": "udp",
                    "format": "rfc5424", "facility": "local0"}})
    res = client.post("/api/syslog/test", headers=ADMIN, json={"message": "hello syslog"})
    assert res.status_code == 200 and res.json()["ok"] is True
    assert sent and "hello syslog" in sent[0][1]
    assert sent[0][0]["host"] == "10.0.0.20"
    assert client.post("/api/syslog/test", headers=VIEWER, json={}).status_code == 403


def test_ingested_events_trigger_forwarding_hook(monkeypatch):
    calls = []
    monkeypatch.setattr(syslog_service, "forward_events",
                        lambda db, events: (calls.append(len(events)) or len(events)))
    r = client.post("/api/aidr/events/ingest", headers={"X-Role": "operator", "X-User": "bob"},
                    json={"events": [{"ts": time.time(), "source": "linux-journal",
                                      "message": "Failed password for bob from 203.0.113.99"}]})
    assert r.status_code == 201 and r.json()["stored"] == 1
    assert calls == [1]
