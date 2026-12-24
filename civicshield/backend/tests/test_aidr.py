"""AiDR: YARA engine, event ingestion/correlation, AI triage fallback, actions."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_ROOT = Path(__file__).resolve().parents[2]
for _p in (_ROOT, _ROOT / "backend"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from avds_agent import spec as av_spec  # noqa: E402
from app.aidr import service, yara_engine  # noqa: E402
from app.aidr.models import (  # noqa: E402
    AiDRFirewallSnapshot, AiDRReview, ResponseAction, SecurityEvent, YaraRule,
)
from app.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import Incident  # noqa: E402

client = TestClient(app)
ADMIN = {"X-Role": "admin", "X-User": "alice"}
OPERATOR = {"X-Role": "operator", "X-User": "bob"}
VIEWER = {"X-Role": "viewer", "X-User": "carol"}


@pytest.fixture(autouse=True)
def clean_aidr():
    db = SessionLocal()
    try:
        for model in (SecurityEvent, AiDRReview, ResponseAction, AiDRFirewallSnapshot, YaraRule):
            db.query(model).delete()
        for inc in db.query(Incident).filter(Incident.source == "aidr").all():
            db.delete(inc)
        db.commit()
    finally:
        db.close()
    yield
    db = SessionLocal()
    try:
        for model in (SecurityEvent, AiDRReview, ResponseAction, AiDRFirewallSnapshot, YaraRule):
            db.query(model).delete()
        for inc in db.query(Incident).filter(Incident.source == "aidr").all():
            db.delete(inc)
        db.commit()
    finally:
        db.close()


def test_yara_subset_engine_and_validation():
    src = r'''
rule TEST_Webshell : webshell {
  meta:
    severity = "high"
  strings:
    $a = "eval($_POST" nocase
    $b = { 4D 5A ?? 00 }
    $c = /base64_decode\s*\(/i
  condition:
    any of them
}'''
    ok, names, errors = yara_engine.validate_source(src)
    assert ok and names == ["TEST_Webshell"] and errors == []
    rules = yara_engine.compile_source(src)
    assert [m["rule"] for m in yara_engine.scan_bytes(rules, b"<?php EVAL($_POST['x']); ?>")] == ["TEST_Webshell"]
    assert [m["rule"] for m in yara_engine.scan_bytes(rules, b"MZ\x00\x00")] == ["TEST_Webshell"]
    bad = yara_engine.validate_source('rule bad { strings: $a = "x" condition: $a and }')
    assert not bad[0] and bad[2]


def test_yara_api_and_builtin_seed():
    db = SessionLocal()
    try:
        assert service.seed_builtin_yara(db) >= 5
    finally:
        db.close()
    rules = client.get("/api/aidr/yara", headers=VIEWER).json()["rules"]
    assert len(rules) >= 5 and all(r["builtin"] for r in rules)
    created = client.post("/api/aidr/yara", headers=OPERATOR, json={
        "name": "TEST_Custom", "severity": "high",
        "source": 'rule TEST_Custom { strings: $a = "evil_marker" condition: $a }',
        "description": "test rule", "tags": ["test"],
    })
    assert created.status_code == 201, created.text
    rid = created.json()["id"]
    bad = client.post("/api/aidr/yara", headers=OPERATOR, json={
        "name": "TEST_Bad", "source": "not valid yara"})
    assert bad.status_code == 422
    test = client.post("/api/aidr/yara/test", headers=VIEWER, json={
        "source": 'rule R { strings: $a = "needle" condition: $a }', "sample": "a needle here"})
    assert test.status_code == 200 and test.json()["matches"][0]["rule"] == "R"
    toggle = client.patch(f"/api/aidr/yara/{rid}", headers=OPERATOR, json={"enabled": False})
    assert toggle.json()["enabled"] is False
    assert client.delete(f"/api/aidr/yara/{rid}", headers=OPERATOR).status_code == 403
    assert client.delete(f"/api/aidr/yara/{rid}", headers=ADMIN).status_code == 200


def test_event_ingest_correlation_and_ai_triage():
    now = time.time()
    events = [{"ts": now - 2 + i * 0.1, "source": "console", "category": "auth",
               "action": "console_login_failed", "outcome": "failure", "severity": "medium",
               "username": "root", "src_ip": "203.0.113.77",
               "message": "Failed password for root from 203.0.113.77"} for i in range(6)]
    res = client.post("/api/aidr/events/ingest", headers=OPERATOR, json={"events": events})
    assert res.status_code == 201, res.text
    assert res.json()["stored"] == 6
    assert res.json()["incidents_created"] == 1
    # duplicate upload is deduplicated
    dup = client.post("/api/aidr/events/ingest", headers=OPERATOR, json={"events": events}).json()
    assert dup["stored"] == 0
    ev = client.get("/api/aidr/events?severity=medium&q=203.0.113.77", headers=VIEWER).json()
    assert ev["total"] == 6 and ev["items"][0]["action"] == "console_login_failed"
    ov = client.get("/api/aidr/overview", headers=VIEWER).json()
    assert ov["counts"]["events_24h"] >= 6
    incs = [i for i in client.get("/api/incidents", headers=VIEWER).json() if i["source"] == "aidr"]
    assert len(incs) == 1
    iid = incs[0]["id"]
    assert "brute force" in incs[0]["title"].lower()
    review = client.post(f"/api/aidr/incidents/{iid}/review", headers=OPERATOR, json={})
    assert review.status_code == 200, review.text
    body = review.json()
    assert body["review"]["model"] == "fallback"
    assert body["review"]["severity"] in ("critical", "high", "medium")
    actions = body["created_actions"]
    assert any(a["action_type"] == "block_ip" and a["target"] == "203.0.113.77" for a in actions)
    detail = client.get(f"/api/incidents/{iid}", headers=VIEWER).json()
    assert detail["ai_status"] == "reviewed"
    assert len(detail["ai_events"]) == 6 and len(detail["reviews"]) >= 1
    act = actions[0]
    rejected = client.post(f"/api/aidr/actions/{act['id']}/reject", headers=OPERATOR)
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"


def test_response_action_validation_and_spec():
    assert av_spec.compare_versions(av_spec.AGENT_VERSION, "1.1.0") >= 0
    assert av_spec.job_module("COLLECT_SECURITY_EVENTS") == "aidr.edr"
    assert av_spec.job_module("RESPONSE_ACTION") == "aidr.response"
    assert av_spec.job_module("FIREWALL_LIST") == "aidr.firewall"
    clean = av_spec.validate_job_params("RESPONSE_ACTION", {
        "action": "firewall_block", "target": "block ssh", "direction": "inbound",
        "protocol": "tcp", "port": "22", "remote": "203.0.113.0/24"})
    assert clean["remote"] == "203.0.113.0/24"
    with pytest.raises(ValueError):
        av_spec.validate_job_params("RESPONSE_ACTION", {"action": "block_ip", "target": "not-an-ip"})
    with pytest.raises(ValueError):
        av_spec.validate_job_params("RESPONSE_ACTION", {"action": "rm_rf", "target": "x"})
    # Action creation requires a linked agent; no agent in test DB -> 409
    r = client.post("/api/aidr/actions", headers=OPERATOR, json={
        "action_type": "block_ip", "target": "203.0.113.9", "agent_id": "agt_missing"})
    assert r.status_code == 409
    # viewer cannot create actions / ingest events
    assert client.post("/api/aidr/actions", headers=VIEWER, json={
        "action_type": "block_ip", "target": "203.0.113.9"}).status_code == 403
    assert client.get("/api/aidr/firewall", headers=VIEWER).status_code == 200
    assert client.get("/api/aidr/settings", headers=VIEWER).status_code == 200


def test_agent_clock_skew_auto_recovery(tmp_path):
    from avds_agent import crypto as av_crypto
    from avds_agent.core import AVDSAgent
    from avds_agent.platforms import SimulatedPlatform

    calls = []
    server_now = time.time() + 36000.0  # local clock is 10 hours behind

    def transport(method, path, body=b"", headers=None):
        calls.append((method, path, dict(headers or {})))
        if path == "/api/avds/agent/time":
            return 200, {}, json.dumps({"server_time": server_now}).encode()
        if path.startswith("/api/avds/agent/"):
            if len([c for c in calls if c[1] == path]) == 1:
                return 401, {}, json.dumps({"detail": "timestamp_skew"}).encode()
            ts = float((headers or {}).get("X-AVDS-Timestamp", "0"))
            assert abs(ts - server_now) < 5, "retry must use corrected server time"
            return 200, {}, json.dumps({"ok": True, "server_time": server_now}).encode()
        return 404, {}, b"{}"

    agent = AVDSAgent(tmp_path / "state", SimulatedPlatform(hostname="clock-test"),
                      transport=transport, agent_version="1.1.1")
    key = av_crypto.generate_private_key()
    agent.store.write_json("identity.json", {
        "agent_id": "agt_clocktest", "private_key_pem": av_crypto.private_key_to_pem(key).decode("ascii"),
        "public_key": av_crypto.private_public_b64(key),
    })
    status, _h, content = agent._signed_request("GET", "/api/avds/agent/policy")
    assert status == 200 and json.loads(content.decode())["ok"] is True
    assert any(c[1] == "/api/avds/agent/time" for c in calls)
    assert abs(agent._server_time_offset - 36000.0) < 10
    persisted = agent.store.read_json("clock_offset.json", {})
    assert abs(float(persisted.get("offset_seconds", 0)) - 36000.0) < 10


def _restore_settings(original):
    client.patch("/api/aidr/settings", headers=ADMIN, json={
        "mode": original.get("mode", "moderate"),
        "auto_review": original.get("auto_review", True),
        "auto_response": original.get("auto_response", "propose"),
        "custom_actions": original.get("custom_actions", ["block_ip", "quarantine_file"]),
        "custom_min_severity": original.get("custom_min_severity", "high"),
    })


def test_readiness_endpoint_reports_integrations_and_layers():
    res = client.get("/api/aidr/readiness", headers=VIEWER)
    assert res.status_code == 200, res.text
    d = res.json()
    assert d["overall"]["total"] == len(d["integrations"]) == 12
    assert {"detect", "triage", "respond", "verify"} <= set(d["overall"]["layers"])
    ids = {i["id"] for i in d["integrations"]}
    assert {"avds_linux", "avds_windows", "firewall", "response", "yara",
            "correlation", "ai_triage", "threat_intel", "console_audit",
            "cloud_identity", "web_access_logs", "dlp_egress"} <= ids
    assert all(0 <= i["score"] <= 100 for i in d["integrations"])
    assert all(set(i["capabilities"]) == {"detect", "triage", "respond", "verify"}
               for i in d["integrations"])
    assert d["mode"]["id"] in ("low", "moderate", "high", "custom")
    assert client.get("/api/aidr/readiness", headers={"X-Role": "bogus"}).status_code in (200, 401, 403)


def test_enforcement_modes_policy_and_high_alert_execution(monkeypatch):
    original = client.get("/api/aidr/settings", headers=ADMIN).json()
    created: list = []
    try:
        high = client.patch("/api/aidr/settings", headers=ADMIN, json={"mode": "high"})
        assert high.status_code == 200, high.text
        body = high.json()
        assert body["mode"] == "high" and body["high_alert"] is True
        assert body["auto_review"] is True and body["auto_response"] == "auto_block"
        assert set(body["auto_approve_actions"]) >= {
            "block_ip", "kill_process", "quarantine_file", "isolate_host"}
        assert body["auto_approve_min_severity"] == "low"

        db = SessionLocal()
        try:
            allowed, min_sev = service._auto_approve_policy(db)
            assert allowed == {"block_ip", "kill_process", "quarantine_file", "isolate_host"}
            assert min_sev == "low"
        finally:
            db.close()

        # High-alert executes AI proposals without approval (including isolate_host)
        approved: list = []
        def fake_approve(db, actor, action_id):
            row = db.get(ResponseAction, int(action_id))
            row.status = "queued"
            row.approved_by = actor
            row.job_id = f"job_test_{action_id}"
            db.commit()
            approved.append((action_id, actor))
            return row
        monkeypatch.setattr(service, "approve_response_action", fake_approve)
        db = SessionLocal()
        try:
            row = ResponseAction(action_type="isolate_host", target="host", agent_id="agt_test",
                                 status="pending_approval", mode="ai", reversible=1,
                                 created_at=time.time())
            db.add(row)
            db.commit()
            db.refresh(row)
            created.append(row.id)
            service._auto_approve_if_enabled(db, row, "low", actor="aidr")
            db.refresh(row)
            assert row.status == "queued" and row.mode == "auto"
            assert approved and approved[-1][0] == row.id
        finally:
            db.close()

        # Low mode never auto-approves anything
        low = client.patch("/api/aidr/settings", headers=ADMIN, json={"mode": "low"}).json()
        assert low["mode"] == "low" and low["auto_approve_enabled"] is False
        assert low["auto_review"] is False and low["auto_response"] == "propose"
        db = SessionLocal()
        try:
            row2 = ResponseAction(action_type="block_ip", target="203.0.113.50",
                                  agent_id="agt_test", status="pending_approval",
                                  mode="ai", reversible=1, created_at=time.time())
            db.add(row2)
            db.commit()
            db.refresh(row2)
            created.append(row2.id)
            service._auto_approve_if_enabled(db, row2, "critical", actor="aidr")
            db.refresh(row2)
            assert row2.status == "pending_approval"
        finally:
            db.close()

        custom = client.patch("/api/aidr/settings", headers=ADMIN, json={
            "mode": "custom", "auto_review": True, "auto_response": "auto_block",
            "custom_actions": ["block_ip", "quarantine_file"],
            "custom_min_severity": "critical"}).json()
        assert custom["mode"] == "custom" and custom["auto_approve_enabled"] is True
        assert custom["auto_approve_actions"] == ["block_ip", "quarantine_file"]
        assert custom["auto_approve_min_severity"] == "critical"

        assert client.patch("/api/aidr/settings", headers=ADMIN,
                            json={"mode": "god"}).status_code == 422
        assert client.patch("/api/aidr/settings", headers=ADMIN,
                            json={"custom_min_severity": "nope"}).status_code == 422
        # Granular edits without a mode switch into Custom automatically
        auto = client.patch("/api/aidr/settings", headers=ADMIN,
                            json={"auto_response": "propose"}).json()
        assert auto["mode"] == "custom" and auto["auto_approve_enabled"] is False
    finally:
        _restore_settings(original)
        db = SessionLocal()
        try:
            for rid in created:
                row = db.get(ResponseAction, rid)
                if row is not None:
                    db.delete(row)
            db.commit()
        finally:
            db.close()
