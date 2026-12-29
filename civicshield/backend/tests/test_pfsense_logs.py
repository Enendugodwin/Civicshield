"""pfSense filterlog parsing and network port-scan correlation."""
from __future__ import annotations

import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

_ROOT = Path(__file__).resolve().parents[2]
for _p in (_ROOT, _ROOT / "backend"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from app.aidr.service import normalize_event  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)
OPERATOR = {"X-Role": "operator", "X-User": "pfsense-test"}
VIEWER = {"X-Role": "viewer", "X-User": "pfsense-viewer"}


def _filterlog(src: str, dst: str, dport: int, action: str = "block") -> str:
    # pfSense IPv4 filterlog fields (rule#, subrule, anchor, tracker, iface,
    # reason, action, direction, ipver, tos, ecn, ttl, id, offset, flags,
    # protoid, protoname, length, src, dst, srcport, dstport...)
    return (
        "Dec 29 09:41:49 filterlog[75522]: "
        f"4,,,1000000103,em0,match,{action},in,4,0x0,,128,48710,0,DF,6,tcp,52,"
        f"{src},{dst},51077,{dport},0,S,39326055,,65535,,mss;nop;wscale"
    )


def test_pfsense_filterlog_normalization():
    ev = normalize_event({"ts": time.time(), "source": "syslog", "category": "syslog",
                          "message": _filterlog("192.168.118.1", "192.168.118.130", 23)},
                         agent_id="", hostname="pfSense-FW")
    assert ev["category"] == "network"
    assert ev["action"] == "firewall_block"
    assert ev["severity"] == "low"
    assert ev["src_ip"] == "192.168.118.1"
    assert ev["dst_ip"] == "192.168.118.130"
    assert ev["dst_port"] == "23"


def test_pfsense_port_scan_correlation():
    now = time.time()
    src = "203.0.113.210"
    events = [{"ts": now + i * 0.1, "source": "syslog", "category": "syslog",
               "message": _filterlog(src, "192.168.118.130", 20 + i)}
              for i in range(11)]
    r = client.post("/api/aidr/events/ingest", headers=OPERATOR, json={"events": events})
    assert r.status_code == 201, r.text
    incidents = client.get("/api/incidents", headers=VIEWER).json()
    scan = [i for i in incidents if "Network port scan" in i["title"] and src in i["title"]]
    assert scan and scan[0]["severity"] == "high" and scan[0]["category"] == "network"
