"""War Room Phase 3: presence registry + webhook alert signature."""
from __future__ import annotations

import hashlib
import hmac
import json

from app import notifications
from app.main import (_war_presence_join, _war_presence_leave, _war_presence_snapshot,
                      _war_presence_touch)


def test_war_presence_registry_lifecycle():
    iid = 987654
    try:
        _war_presence_join(iid, "c1", "alice", "admin")
        _war_presence_join(iid, "c2", "bob", "operator")
        snap = _war_presence_snapshot(iid)
        assert [p["username"] for p in snap] == ["alice", "bob"]
        assert snap[0]["role"] == "admin"
        _war_presence_touch(iid, "c1")
        _war_presence_leave(iid, "c1")
        snap2 = _war_presence_snapshot(iid)
        assert [p["username"] for p in snap2] == ["bob"]
        _war_presence_leave(iid, "c2")
        assert _war_presence_snapshot(iid) == []
    finally:
        _war_presence_leave(iid, "c1")
        _war_presence_leave(iid, "c2")


def test_webhook_hmac_signature_and_payload(monkeypatch):
    captured = {}

    class _Resp:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=0):
        captured["url"] = req.full_url
        captured["headers"] = dict(req.headers)
        captured["body"] = req.data
        return _Resp()

    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    res = notifications.send_webhook(
        {"enabled": True, "url": "https://hooks.example.org/alert", "secret": "s3cret"},
        "incident_created", "New incident", "Incident body", severity="critical")
    assert res["ok"] is True
    headers = {k.lower(): v for k, v in captured["headers"].items()}
    payload = json.loads(captured["body"].decode("utf-8"))
    assert payload["event"] == "incident_created" and payload["severity"] == "critical"
    assert payload["subject"] == "New incident" and payload["source"] == "civicshield"
    assert headers.get("x-civicshield-event") == "incident_created"
    expected = "sha256=" + hmac.new(b"s3cret", captured["body"], hashlib.sha256).hexdigest()
    assert headers["X-CivicShield-Signature".lower()] == expected
