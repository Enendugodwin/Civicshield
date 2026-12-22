"""AVDS centrally managed agent: enrollment, auth, jobs, policy, updates, rollouts."""
from __future__ import annotations

import base64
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

from avds_agent import crypto as av_crypto  # noqa: E402
from avds_agent.core import AVDSAgent, EnrollmentError, TransportError  # noqa: E402
from avds_agent.platforms import SimulatedPlatform  # noqa: E402
from app.main import app  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.avds import service  # noqa: E402
from app.avds.models import (  # noqa: E402
    AVDSAgent as AVDSAgentRow, AVDSAssetLink, AVDSEnrollmentToken, AVDSJob, AVDSPolicyBundle,
    AVDSRelease, AVDSRequestNonce, AVDSRollout, AVDSTelemetry, AVDSUpdateHistory,
)
from app.models.models import Asset, AuditEvent, Finding, AssessmentResult, AssessmentRun  # noqa: E402

client = TestClient(app)
ADMIN = {"X-Role": "admin", "X-User": "alice"}
OPERATOR = {"X-Role": "operator", "X-User": "bob"}
VIEWER = {"X-Role": "viewer", "X-User": "carol"}


def transport(method: str, path: str, body: bytes = b"", headers=None):
    r = client.request(method, path, content=body if body else None, headers=headers or {})
    return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.content


@pytest.fixture(autouse=True)
def clean_avds(monkeypatch, tmp_path):
    monkeypatch.setenv("AVDS_SIGNING_KEY_PATH", str(tmp_path / "signing.pem"))
    monkeypatch.delenv("AVDS_MIN_SUPPORTED_VERSION", raising=False)
    monkeypatch.setenv("AVDS_OFFLINE_AFTER_SECONDS", "90")
    monkeypatch.setenv("AVDS_POLICY_TTL_SECONDS", "86400")
    service.reset_signing_key_cache()
    db = SessionLocal()
    try:
        for model in (AVDSRequestNonce, AVDSTelemetry, AVDSUpdateHistory, AVDSJob,
                      AVDSPolicyBundle, AVDSRollout, AVDSRelease, AVDSEnrollmentToken,
                      AVDSAssetLink, AVDSAgentRow):
            db.query(model).delete()
        # remove test-owned assist asset + its detection rows
        for a in db.query(Asset).filter(Asset.hostname.like("assist-%")).all():
            db.query(Finding).filter(Finding.asset_id == str(a.id)).delete()
            db.query(AssessmentResult).filter(AssessmentResult.asset_id == str(a.id)).delete()
            db.delete(a)
        for run in db.query(AssessmentRun).filter(AssessmentRun.scope.like("asset:%")).all():
            if not db.query(AssessmentResult).filter(AssessmentResult.run_id == run.id).count():
                db.delete(run)
        db.commit()
    finally:
        db.close()
    yield


def enroll(tmp_path, name="sim-1", os_name="linux", arch="x86_64", group="default",
           version="1.0.0", fail_versions=None, sync=True):
    token = client.post("/api/avds/enrollment-tokens",
                        json={"label": name, "group_name": group, "max_uses": 5},
                        headers=ADMIN).json()["token"]
    plat = SimulatedPlatform(os_name=os_name, arch=arch, hostname=name)
    agent = AVDSAgent(tmp_path / name, plat, transport=transport, agent_version=version,
                      hooks={"fail_activation_versions": set(fail_versions or [])})
    data = agent.enroll(token, name=name, group_name=group)
    if sync:
        agent.run_once()
    return agent, data["agent_id"]


def enable_module(agent, agent_id, module):
    r = client.patch(f"/api/avds/agents/{agent_id}/modules",
                     json={"modules": {module: True}}, headers=ADMIN)
    assert r.status_code == 200, r.text
    agent.run_once()
    return r.json()


def make_release(version="1.1.0", os_name="linux", arch="x86_64", **kw):
    body = {"version": version, "os": os_name, "arch": arch, "notes": "test release", **kw}
    r = client.post("/api/avds/releases", json=body, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()


def jobs_of(agent_id, status=None):
    r = client.get("/api/avds/jobs", params={"agent_id": agent_id, **({"status": status} if status else {})})
    assert r.status_code == 200
    return r.json()


# ---------------------------------------------------------------------------
# Enrollment / identity / security
# ---------------------------------------------------------------------------


def test_enrollment_valid_invalid_single_use_and_version_gate(tmp_path):
    r = client.post("/api/avds/enrollment-tokens",
                    json={"label": "tok", "ttl_seconds": 900, "max_uses": 1}, headers=ADMIN)
    assert r.status_code == 201
    token = r.json()["token"]
    # viewer/operator cannot mint tokens
    assert client.post("/api/avds/enrollment-tokens", json={}, headers=OPERATOR).status_code == 403
    assert client.post("/api/avds/enrollment-tokens", json={}, headers=VIEWER).status_code == 403

    bad = AVDSAgent(tmp_path / "bad", SimulatedPlatform(hostname="bad"), transport=transport)
    with pytest.raises(EnrollmentError):
        bad.enroll("avds_enroll_wrong-token")

    good = AVDSAgent(tmp_path / "good", SimulatedPlatform(hostname="good"), transport=transport)
    data = good.enroll(token)
    assert data["agent_id"].startswith("agt_")

    # token is single-use
    again = AVDSAgent(tmp_path / "again", SimulatedPlatform(hostname="again"), transport=transport)
    with pytest.raises(EnrollmentError):
        again.enroll(token)

    # minimum supported version gate
    tok2 = client.post("/api/avds/enrollment-tokens", json={"label": "old"}, headers=ADMIN).json()["token"]
    old = AVDSAgent(tmp_path / "old", SimulatedPlatform(hostname="old"), transport=transport,
                    agent_version="0.9.0")
    with pytest.raises(EnrollmentError) as exc:
        old.enroll(tok2)
    assert "426" in str(exc.value) or "minimum" in str(exc.value).lower()


def test_expired_enrollment_token_rejected(tmp_path):
    token = client.post("/api/avds/enrollment-tokens",
                        json={"label": "short", "ttl_seconds": 60}, headers=ADMIN).json()["token"]
    plat = SimulatedPlatform(hostname="late")
    agent = AVDSAgent(tmp_path / "late", plat, transport=transport)
    priv = av_crypto.generate_private_key()
    body = {"token": token, "hostname": "late", "name": "late", "os": "linux", "arch": "x86_64",
            "agent_version": "1.0.0", "group_name": "default",
            "public_key": av_crypto.private_public_b64(priv), "modules": {}}
    db = SessionLocal()
    try:
        from fastapi import HTTPException
        future = time.time() + 3600
        with pytest.raises(HTTPException) as exc:
            service.enroll_agent(db, body, now=future)
        assert exc.value.status_code == 401
    finally:
        db.close()


def test_revoked_agent_credentials_and_audit(tmp_path):
    agent, aid = enroll(tmp_path)
    r = client.post(f"/api/avds/agents/{aid}/revoke", headers=ADMIN)
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    hb = agent.heartbeat()
    assert hb.get("ok") is False and hb.get("revoked_or_unauthorized") is True
    # further authenticated requests are refused even with valid old signature
    status, _h, _c = agent._signed_request("POST", "/api/avds/agent/credentials/rotate",
                                           {"public_key": av_crypto.private_public_b64(av_crypto.generate_private_key())})
    assert status in (401, 403)
    # audit trail exists
    db = SessionLocal()
    try:
        from app.models.models import AuditEvent
        acts = [e.action for e in db.query(AuditEvent).filter(AuditEvent.detail.like(f"%{aid}%")).all()]
        assert "avds.agent.enrolled" in acts and "avds.agent.revoked" in acts
    finally:
        db.close()


def test_credential_rotation_old_key_invalid(tmp_path):
    agent, aid = enroll(tmp_path)
    old_key = agent._private_key()
    res = agent.rotate_credentials()
    assert res["ok"] is True
    # sign with old key manually -> rejected
    body = av_crypto.canonical_json({"agent_version": "1.0.0"})
    ts = str(int(time.time()))
    nonce = "nonce-oldkey-123"
    sig = av_crypto.sign_request(old_key, "POST", "/api/avds/agent/heartbeat", ts, nonce, body)
    headers = {"Content-Type": "application/json", "X-AVDS-Agent-Id": aid,
               "X-AVDS-Timestamp": ts, "X-AVDS-Nonce": nonce, "X-AVDS-Signature": sig}
    r = client.post("/api/avds/agent/heartbeat", content=body, headers=headers)
    assert r.status_code == 401
    assert agent.heartbeat()["ok"] is True


def test_replay_and_bad_signature_rejected(tmp_path):
    agent, aid = enroll(tmp_path)
    ts = str(int(time.time()))
    nonce = "fixed-nonce-abc123"
    key = agent._private_key()
    body = av_crypto.canonical_json({"max_jobs": 5})
    sig = av_crypto.sign_request(key, "POST", "/api/avds/agent/jobs/poll", ts, nonce, body)
    headers = {"Content-Type": "application/json", "X-AVDS-Agent-Id": aid,
               "X-AVDS-Timestamp": ts, "X-AVDS-Nonce": nonce, "X-AVDS-Signature": sig}
    first = client.post("/api/avds/agent/jobs/poll", content=body, headers=headers)
    assert first.status_code == 200
    # Reuse exact signed request (same nonce) -> replay rejected
    replay = client.post("/api/avds/agent/jobs/poll", content=body, headers=headers)
    assert replay.status_code == 401
    # tampered body with old signature and fresh nonce -> rejected
    tampered = av_crypto.canonical_json({"max_jobs": 99})
    headers["X-AVDS-Nonce"] = "another-nonce-xyz"
    r2 = client.post("/api/avds/agent/jobs/poll", content=tampered, headers=headers)
    assert r2.status_code == 401
    # stale timestamp rejected
    old_ts = str(int(time.time()) - 10000)
    old_sig = av_crypto.sign_request(key, "POST", "/api/avds/agent/jobs/poll", old_ts, "fresh-nonce-123", body)
    headers_old = {"Content-Type": "application/json", "X-AVDS-Agent-Id": aid,
                   "X-AVDS-Timestamp": old_ts, "X-AVDS-Nonce": "fresh-nonce-123", "X-AVDS-Signature": old_sig}
    assert client.post("/api/avds/agent/jobs/poll", content=body, headers=headers_old).status_code == 401


# ---------------------------------------------------------------------------
# Connectivity / heartbeat
# ---------------------------------------------------------------------------


def test_offline_reconnect_uses_last_verified_policy(tmp_path):
    agent, aid = enroll(tmp_path)
    assert agent.policy_bundle and agent.policy_bundle["version"] >= 1
    offline = agent.sync_policy  # noqa: F841
    orig = agent.transport

    def down(method, path, body=b"", headers=None):
        raise TransportError("network down")

    agent.transport = down
    res = agent.run_once()
    assert res["ok"] is False and res["offline"] is True
    # cached policy still available while disconnected
    assert agent.policy_bundle["agent_id"] == aid
    assert agent.enabled_modules().get("core.inventory") is True

    # server observes offline after stale heartbeat
    db = SessionLocal()
    try:
        row = db.get(AVDSAgentRow, aid)
        row.last_heartbeat = time.time() - 1000
        db.commit()
    finally:
        db.close()
    listed = client.get("/api/avds/agents", headers=VIEWER).json()
    assert next(a for a in listed if a["id"] == aid)["status"] == "offline"

    agent.transport = orig
    res = agent.run_once()
    assert res["ok"] is True and res["reconnected"] is True
    detail = client.get(f"/api/avds/agents/{aid}", headers=VIEWER).json()
    assert detail["status"] == "online" and detail["online"] is True
    msgs = [t["message"] for t in detail["telemetry"]]
    assert any("reconnected" in m for m in msgs)


# ---------------------------------------------------------------------------
# Jobs: idempotency, approvals, modules
# ---------------------------------------------------------------------------


def test_job_execution_duplicate_idempotency_and_result_ack(tmp_path):
    agent, aid = enroll(tmp_path)
    h = {"X-Role": "operator", "X-User": "bob"}
    r1 = client.post(f"/api/avds/agents/{aid}/jobs",
                     json={"job_type": "INVENTORY_REFRESH", "params": {}, "idempotency_key": "inv-1"},
                     headers=h)
    assert r1.status_code == 201, r1.text
    r2 = client.post(f"/api/avds/agents/{aid}/jobs",
                     json={"job_type": "INVENTORY_REFRESH", "params": {}, "idempotency_key": "inv-1"},
                     headers=h)
    assert r2.json()["id"] == r1.json()["id"]
    job_id = r1.json()["id"]
    # viewer cannot create jobs
    assert client.post(f"/api/avds/agents/{aid}/jobs",
                       json={"job_type": "INVENTORY_REFRESH", "params": {}}, headers=VIEWER).status_code == 403
    # unknown/unsafe job rejected
    bad = client.post(f"/api/avds/agents/{aid}/jobs",
                      json={"job_type": "REMOTE_SHELL", "params": {"cmd": "id"}}, headers=h)
    assert bad.status_code == 422
    bad_params = client.post(f"/api/avds/agents/{aid}/jobs",
                             json={"job_type": "INVENTORY_REFRESH", "params": {"cmd": "id"}}, headers=h)
    assert bad_params.status_code == 422

    out = agent.run_once()
    executed = [j for j in out["jobs"] if j["job_id"] == job_id]
    assert executed and executed[0]["status"] == "succeeded"
    job = client.get(f"/api/avds/jobs/{job_id}", headers=VIEWER).json()
    assert job["status"] == "succeeded"
    assert job["result"]["inventory"]["simulated"] is True

    # duplicate ACK from agent is idempotent
    dup_ack = agent.report_result({"job_id": job_id}, "succeeded", job["result"], None)
    assert dup_ack["ok"] is True
    assert client.get(f"/api/avds/jobs/{job_id}", headers=VIEWER).json()["status"] == "succeeded"
    # re-delivered job is not executed twice (cached result)
    cached = agent.execute_job({"job_id": job_id, "job_type": "INVENTORY_REFRESH", "params": {}})
    assert cached.get("duplicate") is True


def test_sensitive_jobs_require_admin_approval_and_module(tmp_path):
    agent, aid = enroll(tmp_path)
    # enforce.host disabled by default -> privileged job refused
    blocked = client.post(f"/api/avds/agents/{aid}/jobs",
                          json={"job_type": "POLICY_APPLY", "params": {}}, headers=OPERATOR)
    assert blocked.status_code == 409
    enable_module(agent, aid, "enforce.host")

    r = client.post(f"/api/avds/agents/{aid}/jobs",
                    json={"job_type": "POLICY_APPLY", "params": {}}, headers=OPERATOR)
    assert r.status_code == 201
    job = r.json()
    assert job["status"] == "pending_approval" and job["approved"] is False
    # unapproved sensitive job is never dispatched
    out = agent.run_once()
    assert not [j for j in out["jobs"] if j["job_id"] == job["id"]]
    # operator cannot approve; admin can
    assert client.post(f"/api/avds/jobs/{job['id']}/approve", headers=OPERATOR).status_code == 403
    approved = client.post(f"/api/avds/jobs/{job['id']}/approve", headers=ADMIN)
    assert approved.status_code == 200 and approved.json()["status"] == "queued"
    out = agent.run_once()
    executed = [j for j in out["jobs"] if j["job_id"] == job["id"]]
    assert executed and executed[0]["status"] == "succeeded"
    final = client.get(f"/api/avds/jobs/{job['id']}", headers=VIEWER).json()
    assert final["status"] == "succeeded" and final["approved_by"] == "alice"

    # agent itself refuses unapproved sensitive job
    direct = agent.execute_job({"job_id": "job_direct_1", "job_type": "POLICY_APPLY",
                                "params": {}, "approved": False})
    assert direct["status"] == "failed" and direct["error"] == "approval_required"


def test_module_enable_disable_and_config_sync(tmp_path):
    agent, aid = enroll(tmp_path)
    # config update bumps signed policy, agent syncs new config
    r = client.patch(f"/api/avds/agents/{aid}/config",
                     json={"config": {"heartbeat_interval_seconds": 15, "log_level": "debug"}},
                     headers=ADMIN)
    assert r.status_code == 200, r.text
    assert r.json()["agent"]["config"]["log_level"] == "debug"
    out = agent.run_once()
    assert out["policy_sync"] and out["policy_sync"]["ok"] is True
    assert agent.config["heartbeat_interval_seconds"] == 15
    # unknown config key rejected
    assert client.patch(f"/api/avds/agents/{aid}/config",
                        json={"config": {"arbitrary_command": "rm -rf /"}}, headers=ADMIN).status_code == 422
    # operator cannot change config or modules
    assert client.patch(f"/api/avds/agents/{aid}/modules",
                        json={"modules": {"scan.vulnerability": False}}, headers=OPERATOR).status_code == 403

    # disable vulnerability module -> server and agent refuse job
    r = client.patch(f"/api/avds/agents/{aid}/modules",
                     json={"modules": {"scan.vulnerability": False}}, headers=ADMIN)
    assert r.status_code == 200
    denied = client.post(f"/api/avds/agents/{aid}/jobs",
                         json={"job_type": "VULNERABILITY_ASSESSMENT", "params": {}}, headers=OPERATOR)
    assert denied.status_code == 409
    agent.run_once()
    assert agent.enabled_modules().get("scan.vulnerability") is False
    direct = agent.execute_job({"job_id": "job_direct_2", "job_type": "VULNERABILITY_ASSESSMENT",
                                "params": {}, "approved": True})
    assert direct["status"] == "failed" and "module_disabled" in direct["error"]
    # dependency integrity: cannot disable core.inventory while scan depends on it
    assert client.patch(f"/api/avds/agents/{aid}/modules",
                        json={"modules": {"scan.vulnerability": True, "core.inventory": False}},
                        headers=ADMIN).status_code == 409
    # re-enable and run a successful assessment
    r = client.patch(f"/api/avds/agents/{aid}/modules",
                     json={"modules": {"scan.vulnerability": True}}, headers=ADMIN)
    assert r.status_code == 200
    j = client.post(f"/api/avds/agents/{aid}/jobs",
                    json={"job_type": "VULNERABILITY_ASSESSMENT", "params": {}}, headers=OPERATOR)
    assert j.status_code == 201
    out = agent.run_once()
    assert any(x["job_type"] == "VULNERABILITY_ASSESSMENT" and x["status"] == "succeeded" for x in out["jobs"])


# ---------------------------------------------------------------------------
# Policies: signature, expiry, downgrade, apply / verify / rollback
# ---------------------------------------------------------------------------


def test_policy_signature_expiry_tamper_and_downgrade(tmp_path):
    agent, aid = enroll(tmp_path)
    assert agent.policy_bundle["version"] == 1
    key = service.load_signing_key()
    db = SessionLocal()
    try:
        row = db.get(AVDSAgentRow, aid)
        # expired bundle is rejected and cached policy retained
        exp = service.issue_policy_bundle(db, row, "test", ttl_seconds=-120)
        exp_doc = json.loads(exp.policy_json)
        orig_transport = agent.transport

        def serve(bundle, signature):
            def t(method, path, body=b"", headers=None):
                if method == "GET" and path == "/api/avds/agent/policy":
                    payload = av_crypto.canonical_json({"bundle": bundle, "signature": signature})
                    return 200, {"content-type": "application/json"}, payload
                return orig_transport(method, path, body, headers)
            return t

        agent.transport = serve(exp_doc, exp.signature)
        res = agent.sync_policy()
        assert res["ok"] is False and res["error"] == "policy_expired"
        assert agent.policy_bundle["version"] == 1

        # invalid signature / tampered bundle rejected
        good_doc = service._build_policy_doc(row, 2, time.time(), 3600)
        wrong_sig = av_crypto.sign_payload(av_crypto.generate_private_key(), good_doc)
        agent.transport = serve(good_doc, wrong_sig)
        res = agent.sync_policy()
        assert res["ok"] is False and res["error"] == "invalid_policy_signature"
        tampered = dict(good_doc, config={**good_doc["config"], "log_level": "error"})
        real_sig = av_crypto.sign_payload(key, good_doc)
        agent.transport = serve(tampered, real_sig)
        res = agent.sync_policy()
        assert res["ok"] is False and res["error"] == "invalid_policy_signature"
        assert agent.policy_bundle["version"] == 1

        # valid v2 accepted, then signed v1 downgrade rejected
        valid_doc = service._build_policy_doc(row, 2, time.time(), 3600)
        valid_sig = av_crypto.sign_payload(key, valid_doc)
        agent.transport = serve(valid_doc, valid_sig)
        assert agent.sync_policy()["ok"] is True
        assert agent.policy_bundle["version"] == 2
        old_doc = service._build_policy_doc(row, 1, time.time(), 3600)
        agent.transport = serve(old_doc, av_crypto.sign_payload(key, old_doc))
        res = agent.sync_policy()
        assert res["ok"] is False and res["error"] == "policy_downgrade_rejected"
        assert agent.policy_bundle["version"] == 2
        agent.transport = orig_transport
    finally:
        db.close()


def test_policy_apply_verify_and_rollback(tmp_path):
    agent, aid = enroll(tmp_path)
    enable_module(agent, aid, "enforce.host")
    rc = client.patch(f"/api/avds/agents/{aid}/config",
                      json={"config": {"enforcement_actions": ["host.require_mfa"]}}, headers=ADMIN)
    assert rc.status_code == 200
    agent.run_once()  # sync policy with enforcement action

    apply_job = client.post(f"/api/avds/agents/{aid}/jobs",
                            json={"job_type": "POLICY_APPLY", "params": {}}, headers=OPERATOR).json()
    assert client.post(f"/api/avds/jobs/{apply_job['id']}/approve", headers=ADMIN).status_code == 200
    agent.run_once()
    done = client.get(f"/api/avds/jobs/{apply_job['id']}", headers=VIEWER).json()
    assert done["status"] == "succeeded" and done["result"]["actions"] == ["host.require_mfa"]
    assert "host.require_mfa" in done["result"]["applied"]

    verify_job = client.post(f"/api/avds/agents/{aid}/jobs",
                             json={"job_type": "POLICY_VERIFY", "params": {}}, headers=OPERATOR).json()
    agent.run_once()
    v = client.get(f"/api/avds/jobs/{verify_job['id']}", headers=VIEWER).json()
    assert v["status"] == "succeeded" and v["result"].get("verified") is True, v

    # change config -> new policy; apply then rollback to previous policy (approved)
    client.patch(f"/api/avds/agents/{aid}/config",
                 json={"config": {"enforcement_actions": []}}, headers=ADMIN)
    agent.run_once()
    apply2 = client.post(f"/api/avds/agents/{aid}/jobs",
                         json={"job_type": "POLICY_APPLY", "params": {}}, headers=OPERATOR).json()
    client.post(f"/api/avds/jobs/{apply2['id']}/approve", headers=ADMIN)
    agent.run_once()
    rollback = client.post(f"/api/avds/agents/{aid}/jobs",
                           json={"job_type": "POLICY_ROLLBACK", "params": {}}, headers=OPERATOR).json()
    assert rollback["status"] == "pending_approval"
    client.post(f"/api/avds/jobs/{rollback['id']}/approve", headers=ADMIN)
    agent.run_once()
    rb = client.get(f"/api/avds/jobs/{rollback['id']}", headers=VIEWER).json()
    assert rb["status"] == "succeeded" and rb["result"]["rolled_back"] is True


# ---------------------------------------------------------------------------
# Signed releases, rollouts, upgrades, rollback, tamper
# ---------------------------------------------------------------------------


def test_signed_upgrade_success_rollback_and_tamper(tmp_path):
    agent, aid = enroll(tmp_path)
    enable_module(agent, aid, "update.self")
    rel = make_release("1.1.0")
    # manifest signature verifies with control-plane public key
    pub = client.get("/api/avds/overview", headers=VIEWER).json()["signing_public_key"]
    assert av_crypto.verify_payload(pub, rel["manifest"], rel["signature"])

    r = client.post("/api/avds/rollouts", json={"name": "single-1", "release_id": rel["id"],
                                                "mode": "single", "agent_ids": [aid]}, headers=ADMIN)
    assert r.status_code == 201, r.text
    assert r.json()["progress"]["total"] == 1
    out = agent.run_once()
    assert any(j["job_type"] == "AGENT_UPGRADE" and j["status"] == "succeeded" for j in out["jobs"])
    detail = client.get(f"/api/avds/agents/{aid}", headers=VIEWER).json()
    assert detail["agent_version"] == "1.1.0" and detail["update_status"] == "activated"
    assert any(u["status"] == "activated" and u["to_version"] == "1.1.0" for u in detail["updates"])

    # Failed upgrade activation -> automatic rollback, version stays 1.1.0
    agent.fail_activation_versions.add("1.2.0")
    rel2 = make_release("1.2.0")
    r2 = client.post("/api/avds/rollouts", json={"name": "single-2", "release_id": rel2["id"],
                                                 "mode": "single", "agent_ids": [aid]}, headers=ADMIN)
    assert r2.status_code == 201
    out = agent.run_once()
    failed = [j for j in out["jobs"] if j["job_type"] == "AGENT_UPGRADE"]
    assert failed and failed[0]["status"] == "failed", (r2.json(), out, jobs_of(aid))
    assert failed[0]["result"]["rolled_back"] is True and failed[0]["error"] == "activation_health_check_failed"
    detail = client.get(f"/api/avds/agents/{aid}", headers=VIEWER).json()
    assert detail["agent_version"] == "1.1.0" and detail["update_status"] == "rolled_back"
    assert any(u["status"] == "rolled_back" and u["to_version"] == "1.2.0" for u in detail["updates"])

    # explicit administrator rollback to previously installed version (1.0.0)
    rb = client.post(f"/api/avds/agents/{aid}/rollback", headers=ADMIN)
    assert rb.status_code == 200 and rb.json()["job_type"] == "AGENT_ROLLBACK"
    agent.run_once()
    done = client.get(f"/api/avds/jobs/{rb.json()['id']}", headers=VIEWER).json()
    assert done["status"] == "succeeded" and done["result"]["current_version"] == "1.0.0"
    assert client.get(f"/api/avds/agents/{aid}", headers=VIEWER).json()["agent_version"] == "1.0.0"

    # Tampered artifact: control-plane blob modified after signing -> rejected
    enable_module(agent, aid, "update.self")
    rel3 = make_release("1.1.5")
    db = SessionLocal()
    try:
        row = db.get(AVDSRelease, rel3["id"])
        row.artifact_b64 = base64.b64encode(b"tampered-artifact").decode()
        db.commit()
    finally:
        db.close()
    r3 = client.post("/api/avds/rollouts", json={"name": "tamper", "release_id": rel3["id"],
                                                 "mode": "single", "agent_ids": [aid]}, headers=ADMIN)
    assert r3.status_code == 201
    out = agent.run_once()
    tj = [j for j in out["jobs"] if j["job_type"] == "AGENT_UPGRADE"]
    assert tj and tj[0]["status"] == "failed"
    assert "artifact" in tj[0]["error"] or "integrity" in tj[0]["error"]
    assert client.get(f"/api/avds/agents/{aid}", headers=VIEWER).json()["agent_version"] == "1.0.0"

    # Invalid manifest signature -> rejected before staging
    rel4 = make_release("1.1.6")
    db = SessionLocal()
    try:
        row = db.get(AVDSRelease, rel4["id"])
        manifest = json.loads(row.manifest_json)
        manifest["notes"] = "tampered manifest"
        row.manifest_json = json.dumps(manifest)
        db.commit()
    finally:
        db.close()
    r4 = client.post("/api/avds/rollouts", json={"name": "sig", "release_id": rel4["id"],
                                                 "mode": "single", "agent_ids": [aid]}, headers=ADMIN)
    assert r4.status_code == 201
    out = agent.run_once()
    sj = [j for j in out["jobs"] if j["job_type"] == "AGENT_UPGRADE"]
    assert sj and sj[0]["status"] == "failed" and sj[0]["error"] == "invalid_manifest_signature"

    # deployment errors visible in overview
    ov = client.get("/api/avds/overview", headers=VIEWER).json()
    assert ov["recent_update_failures"]


def test_incompatible_release_and_staged_rollouts(tmp_path):
    a1, id1 = enroll(tmp_path, "lin-1", group="plant")
    a2, id2 = enroll(tmp_path, "lin-2", group="plant")
    a3, id3 = enroll(tmp_path, "win-1", os_name="windows", arch="x86_64", group="office")
    for a, aid in ((a1, id1), (a2, id2), (a3, id3)):
        enable_module(a, aid, "update.self")

    # incompatible OS / arch
    win_rel = make_release("2.0.0", os_name="windows", arch="x86_64")
    bad = client.post("/api/avds/rollouts", json={"release_id": win_rel["id"], "mode": "single",
                                                  "agent_ids": [id1]}, headers=ADMIN)
    assert bad.status_code == 422
    arm_rel = make_release("2.0.1", os_name="linux", arch="arm64")
    bad2 = client.post("/api/avds/rollouts", json={"release_id": arm_rel["id"], "mode": "single",
                                                   "agent_ids": [id1]}, headers=ADMIN)
    assert bad2.status_code == 422
    # incompatible agent version window
    future_rel = make_release("2.0.2", compatible_from="5.0.0")
    bad3 = client.post("/api/avds/rollouts", json={"release_id": future_rel["id"], "mode": "single",
                                                   "agent_ids": [id1]}, headers=ADMIN)
    assert bad3.status_code == 422

    rel = make_release("1.1.0")
    # group rollout targets plant group only
    rg = client.post("/api/avds/rollouts", json={"name": "group", "release_id": rel["id"],
                                                 "mode": "group", "group_name": "plant"}, headers=ADMIN)
    assert rg.status_code == 201
    assert set(rg.json()["targets"]) == {id1, id2}

    # canary rollout (explicit subset) paused -> not dispatched, cancelled -> jobs cancelled
    rel_c = make_release("1.2.0")
    rc = client.post("/api/avds/rollouts", json={"name": "canary", "release_id": rel_c["id"],
                                                 "mode": "canary", "canary_count": 1}, headers=ADMIN)
    assert rc.status_code == 201, rc.text
    canary = rc.json()
    assert len(canary["targets"]) == 1
    paused = client.post(f"/api/avds/rollouts/{canary['id']}/pause", headers=ADMIN)
    assert paused.status_code == 200 and paused.json()["status"] == "paused"
    canary_target = canary["targets"][0]
    target_agent = {id1: a1, id2: a2, id3: a3}[canary_target]
    target_agent.run_once()
    held = [j for j in jobs_of(canary_target) if j["rollout_id"] == canary["id"]]
    assert held and all(j["status"] == "queued" and j["attempts"] == 0 for j in held)
    resumed = client.post(f"/api/avds/rollouts/{canary['id']}/resume", headers=ADMIN)
    assert resumed.status_code == 200 and resumed.json()["status"] == "active"
    # promote canary to all compatible agents
    promoted = client.post(f"/api/avds/rollouts/{canary['id']}/promote", headers=ADMIN)
    assert promoted.status_code == 200
    assert set(promoted.json()["targets"]) == {id1, id2}
    # cancel rollout -> queued jobs cancelled, nothing dispatched
    cancelled = client.post(f"/api/avds/rollouts/{canary['id']}/cancel", headers=ADMIN)
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelled"
    target_agent.run_once()
    assert not any(j["rollout_id"] == canary["id"] and j["status"] == "succeeded" for j in jobs_of(canary_target))
    assert all(j["status"] == "cancelled" for j in jobs_of(canary_target) if j["rollout_id"] == canary["id"])

    # selected rollout for Windows agent succeeds
    rel_win = make_release("1.1.0", os_name="windows", arch="x86_64")
    rsel = client.post("/api/avds/rollouts", json={"name": "selected", "release_id": rel_win["id"],
                                                   "mode": "selected", "agent_ids": [id3]}, headers=ADMIN)
    assert rsel.status_code == 201, rsel.text
    a3.run_once()
    assert client.get(f"/api/avds/agents/{id3}", headers=VIEWER).json()["agent_version"] == "1.1.0"


def test_agent_assists_civicshield_evidence_detection_and_asset_binding(tmp_path):
    agent, aid = enroll(tmp_path, name="assist-node-01", sync=False)
    db = SessionLocal()
    try:
        asset = Asset(name="Assist Node", kind="server", hostname="assist-node-01",
                      os_name="Ubuntu 20.04", zone="core", criticality="high",
                      evidence_json="{}")
        db.add(asset)
        db.commit()
        asset_id = asset.id
    finally:
        db.close()
    # agent can be explicitly bound by an administrator
    assert client.post(f"/api/avds/agents/{aid}/bind-asset", json={"asset_id": asset_id}, headers=OPERATOR).status_code == 403
    bound = client.post(f"/api/avds/agents/{aid}/bind-asset", json={"asset_id": asset_id}, headers=ADMIN)
    assert bound.status_code == 200 and bound.json()["linked"] is True
    agent.run_once()
    # collect evidence and feed CivicShield detection
    job = client.post(f"/api/avds/agents/{aid}/jobs",
                      json={"job_type": "EVIDENCE_COLLECTION", "params": {"quick": False}}, headers=OPERATOR)
    assert job.status_code == 201, job.text
    out = agent.run_once()
    done = [j for j in out["jobs"] if j["job_type"] == "EVIDENCE_COLLECTION"]
    assert done and done[0]["status"] == "succeeded"
    final = client.get(f"/api/avds/jobs/{job.json()['id']}", headers=VIEWER).json()
    assist = final["result"]["civicshield"]
    assert assist["linked"] is True and assist["asset_id"] == asset_id
    assert assist["assessment"]["assets"] == 1
    assert assist["assessment"]["results"] > 0
    assert assist["assessment"]["findings"] > 0
    ev = client.get(f"/api/assets/{asset_id}/evidence", headers=VIEWER).json()
    assert ev["evidence"]["collector"]["source"] == "avds-agent"
    assert ev["evidence"]["collector"]["agent_id"] == aid
    assert ev["evidence"]["owner"] == "sim-ops-team"
    assert ev["evidence"]["software"]
    # detection created real CivicShield findings for the linked asset
    db = SessionLocal()
    try:
        assert db.query(Finding).filter(Finding.asset_id == str(asset_id)).count() > 0
        assert db.query(AssessmentRun).filter(AssessmentRun.scope == f"asset:{asset_id}").count() > 0
    finally:
        db.close()
    detail = client.get(f"/api/avds/agents/{aid}", headers=VIEWER).json()
    assert detail["asset"]["linked"] is True and detail["asset"]["asset_id"] == asset_id
    assert any(t["kind"] == "assist" for t in detail["telemetry"])
    # unbound agent reports honest no_linked_asset instead of inventing an asset
    other, other_id = enroll(tmp_path / "other", name="unbound-host", sync=False)
    other.run_once()
    j2 = client.post(f"/api/avds/agents/{other_id}/jobs",
                     json={"job_type": "EVIDENCE_COLLECTION", "params": {}}, headers=OPERATOR)
    other.run_once()
    f2 = client.get(f"/api/avds/jobs/{j2.json()['id']}", headers=VIEWER).json()
    assert f2["result"]["civicshield"]["linked"] is False
    assert f2["result"]["civicshield"]["reason"] == "no_linked_asset"


def test_controlled_uninstall_and_telemetry_logs(tmp_path):
    agent, aid = enroll(tmp_path)
    agent._add_telemetry("warning", "log", "simulated diagnostic event", {"k": "v"})
    agent.send_telemetry()
    logs = client.get(f"/api/avds/agents/{aid}/telemetry", headers=VIEWER).json()
    assert any("simulated diagnostic" in e["message"] for e in logs)
    r = client.post(f"/api/avds/agents/{aid}/uninstall", headers=ADMIN)
    assert r.status_code == 200 and r.json()["job_type"] == "AGENT_UNINSTALL"
    out = agent.run_once()
    assert out["status"] == "uninstalled"
    detail = client.get(f"/api/avds/agents/{aid}", headers=VIEWER).json()
    assert detail["status"] == "uninstalled" and detail["revoked"] is True
    job = client.get(f"/api/avds/jobs/{r.json()['id']}", headers=VIEWER).json()
    assert job["status"] == "succeeded" and job["result"]["controlled"] is True
    # credentials are dead after uninstall
    assert agent.heartbeat().get("ok") is False
