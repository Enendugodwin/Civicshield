"""Windows agent IIS W3C log collector: incremental, bounded, web events."""
from __future__ import annotations

import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
for _p in (_ROOT, _ROOT / "backend"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from app.aidr.service import normalize_event  # noqa: E402
from avds_agent.platforms.windows import WindowsPlatform  # noqa: E402

FIELDS = ("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
          "c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken")


def test_iis_collector_is_incremental_and_normalizes_web_events(tmp_path, monkeypatch):
    monkeypatch.setenv("CIVICSHIELD_IIS_LOG_DIR", str(tmp_path))
    logdir = tmp_path / "W3SVC1"
    logdir.mkdir()
    log = logdir / "u_ex261229.log"
    lines = [
        FIELDS,
        "2026-12-29 08:23:51 192.168.118.134 GET / - 80 - 192.168.118.128 "
        "sqlmap/1.8.2  - 200 0 0 12",
        "2026-12-29 08:23:52 192.168.118.134 GET /products id=1%27+OR+%271%27%3D%271 80 - "
        "192.168.118.128 curl/8.21.0 - 200 0 0 3",
    ]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    platform = WindowsPlatform(hostname="WIN-LAB")
    state = {}
    events = platform._collect_iis_events(50, state)
    assert len(events) == 2
    assert all(e["source"] == "windows-iis" and e["src_ip"] == "192.168.118.128" for e in events)
    assert events[0]["message"].startswith("GET / HTTP/1.1")
    # Backend normalizes the IIS event into the same vuln/scanner rules as syslog.
    scanner = normalize_event(events[0], agent_id="agt_test", hostname="WIN-LAB")
    assert scanner["action"] == "vuln_scanner_activity"
    sqli = normalize_event(events[1], agent_id="agt_test", hostname="WIN-LAB")
    assert sqli["action"] == "vuln_sqli_attempt"
    assert sqli["category"] == "vulnerability_attempt"
    assert sqli["src_ip"] == "192.168.118.128"

    # Nothing new yet.
    assert platform._collect_iis_events(50, state) == []

    # Partial line (no trailing newline) is buffered, then picked up when complete.
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("2026-12-29 08:23:53 192.168.118.134 GET /?q=1%2527%2520OR%2520%25271%2527"
                 "%253D%25271 80 - 192.168.118.128 curl/8.21.0 - 200 0 0 1")
    assert platform._collect_iis_events(50, state) == []
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("\n")
    more = platform._collect_iis_events(50, state)
    assert len(more) == 1
    decoded = normalize_event(more[0], agent_id="agt_test", hostname="WIN-LAB")
    assert decoded["action"] == "vuln_sqli_attempt"
