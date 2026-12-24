"""Syslog forwarding (outbound) and HTTP syslog ingestion (inbound).

Settings are stored as AppSetting rows:
  syslog.forward -> destination host/port/protocol/format/facility + filters
  syslog.ingest  -> enabled flag, shared ingestion token, heartbeat stats

Outbound messages are formatted as RFC 5424 or RFC 3164 and sent over UDP, TCP
or TLS in a daemon thread. Inbound syslog is accepted over HTTPS POST (raw
RFC 3164/5424 lines or JSON) with the per-tenant X-Syslog-Token (or an admin
session), parsed into AiDR security events and correlated into incidents.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import governance
from app.database import get_db
from app.models.models import AuditEvent
from app.security import require_role, role_of

router = APIRouter(prefix="/api/syslog", tags=["syslog"])

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
    "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
    "ntp": 12, "audit": 13, "alert": 14, "clock": 15,
    "local0": 16, "local1": 17, "local2": 18, "local3": 19,
    "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}
FORWARD_DEFAULTS: Dict[str, Any] = {
    "enabled": False, "host": "", "port": 514, "protocol": "udp",
    "format": "rfc5424", "facility": "local0", "app_name": "civicshield",
    "min_severity": "medium",
    "forward_events": True, "forward_incidents": True, "forward_actions": True,
}
INGEST_DEFAULTS: Dict[str, Any] = {
    "enabled": False, "token": "", "last_received_at": 0.0,
    "last_source": "", "total_received": 0,
}

_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.S)
_RFC5424_RE = re.compile(
    r"^(\d{1,3})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", re.S)
_RFC3164_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s\[]+)(?:\[(\d+)\])?:\s?(.*)$", re.S)


def _audit(db: Session, actor: str, action: str, detail: str = "") -> None:
    try:
        db.add(AuditEvent(actor=(actor or "system")[:120], action=action[:120],
                          detail=detail[:2000]))
        db.commit()
    except Exception:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:
            pass


def _actor_admin(request: Request) -> str:
    auth = request.headers.get("authorization")
    x_role = request.headers.get("x-role")
    require_role("admin", role_of(auth, x_role))
    return governance.actor_of(auth, x_role, request.headers.get("x-user"))


def _recipients(value: Any) -> List[str]:
    if isinstance(value, (list, tuple)):
        return [str(x).strip() for x in value if str(x).strip()][:50]
    return [x.strip() for x in re.split(r"[,;\n]+", str(value or "")) if x.strip()][:50]


def _raw_settings(db: Session) -> Dict[str, Any]:
    forward = {**FORWARD_DEFAULTS, **(governance.get_setting(db, "syslog.forward", {}) or {})}
    ingest = {**INGEST_DEFAULTS, **(governance.get_setting(db, "syslog.ingest", {}) or {})}
    return {"forward": forward, "ingest": ingest}


def public_settings(db: Session) -> Dict[str, Any]:
    raw = _raw_settings(db)
    forward = dict(raw["forward"])
    ingest = dict(raw["ingest"])
    if not ingest.get("token"):
        # Do not mint a token until ingestion is enabled or rotated.
        ingest_token = ""
    else:
        ingest_token = str(ingest.get("token"))
    return {
        "forward": forward,
        "ingest": {
            "enabled": bool(ingest.get("enabled")),
            "token": ingest_token,
            "endpoint": "/api/syslog/ingest",
            "last_received_at": float(ingest.get("last_received_at") or 0),
            "last_source": str(ingest.get("last_source") or ""),
            "total_received": int(ingest.get("total_received") or 0),
            "received_24h": int(ingest.get("received_24h") or 0),
        },
        "configured": {
            "forward": bool(forward.get("enabled") and forward.get("host")),
            "ingest": bool(ingest.get("enabled") and ingest.get("token")),
        },
    }


def _validate_forward(fwd: Dict[str, Any]) -> None:
    try:
        port = int(fwd.get("port") or 0)
    except (TypeError, ValueError):
        raise HTTPException(422, "syslog port must be an integer")
    if not (1 <= port <= 65535):
        raise HTTPException(422, "syslog port must be 1..65535")
    fwd["port"] = port
    protocol = str(fwd.get("protocol") or "udp").lower()
    if protocol not in ("udp", "tcp", "tls"):
        raise HTTPException(422, "syslog protocol must be udp, tcp or tls")
    fwd["protocol"] = protocol
    fmt = str(fwd.get("format") or "rfc5424").lower()
    if fmt not in ("rfc5424", "rfc3164"):
        raise HTTPException(422, "syslog format must be rfc5424 or rfc3164")
    fwd["format"] = fmt
    fac = str(fwd.get("facility") or "local0").lower()
    if fac not in FACILITIES:
        raise HTTPException(422, "unknown syslog facility")
    fwd["facility"] = fac
    min_sev = str(fwd.get("min_severity") or "medium").lower()
    if min_sev not in SEVERITY_RANK:
        raise HTTPException(422, "min_severity must be low, medium, high or critical")
    fwd["min_severity"] = min_sev
    if fwd.get("enabled") and not str(fwd.get("host") or "").strip():
        raise HTTPException(422, "enabled syslog forwarding requires a host")


def update_settings(db: Session, actor: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    raw = _raw_settings(db)
    fwd = dict(raw["forward"])
    ingest = dict(raw["ingest"])
    if isinstance(patch.get("forward"), dict):
        inc = patch["forward"]
        for key in ("host", "app_name"):
            if key in inc and inc[key] is not None:
                fwd[key] = str(inc[key]).strip()
        for key in ("protocol", "format", "facility", "min_severity"):
            if key in inc and inc[key] is not None:
                fwd[key] = str(inc[key]).strip().lower()
        if "port" in inc and inc["port"] is not None:
            fwd["port"] = inc["port"]
        for key in ("enabled", "forward_events", "forward_incidents", "forward_actions"):
            if key in inc:
                fwd[key] = bool(inc[key])
        _validate_forward(fwd)
    if isinstance(patch.get("ingest"), dict):
        inc = patch["ingest"]
        if "enabled" in inc:
            ingest["enabled"] = bool(inc["enabled"])
        if inc.get("rotate_token") or (ingest.get("enabled") and not ingest.get("token")):
            ingest["token"] = "sys_" + secrets.token_urlsafe(24)
        if inc.get("clear_token"):
            ingest["token"] = ""
    governance.set_setting(db, "syslog.forward", fwd, actor)
    governance.set_setting(db, "syslog.ingest", ingest, actor)
    _audit(db, actor, "syslog.settings.updated",
           f"forward_enabled={fwd.get('enabled')} host={fwd.get('host')}:{fwd.get('port')} "
           f"protocol={fwd.get('protocol')} ingest_enabled={ingest.get('enabled')}")
    return public_settings(db)


# ------------------------------------------------------------------ format ---
def ai_severity_to_syslog(severity: str) -> int:
    return {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}.get(
        str(severity or "info").lower(), 6)


def format_syslog(fwd: Dict[str, Any], message: str, severity: str = "info",
                  hostname: str = "civicshield") -> str:
    sev = ai_severity_to_syslog(severity)
    fac = FACILITIES.get(str(fwd.get("facility") or "local0").lower(), 16)
    pri = fac * 8 + sev
    app = str(fwd.get("app_name") or "civicshield")[:48].replace(" ", "_")
    host = str(hostname or "civicshield")[:255].replace(" ", "_")
    text = str(message or "").replace("\r", " ").replace("\n", " | ")[:4000]
    if str(fwd.get("format") or "rfc5424").lower() == "rfc3164":
        stamp = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
        return f"<{pri}>{stamp} {host} {app}: {text}"
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"<{pri}>1 {stamp} {host} {app} - AIDR - {text}"


def _send_raw(fwd: Dict[str, Any], line: str) -> Dict[str, Any]:
    host = str(fwd.get("host") or "").strip()
    if not host:
        return {"ok": False, "detail": "syslog_host_not_configured"}
    try:
        port = int(fwd.get("port") or 514)
    except (TypeError, ValueError):
        return {"ok": False, "detail": "invalid_port"}
    protocol = str(fwd.get("protocol") or "udp").lower()
    payload = (line.rstrip("\n") + "\n").encode("utf-8", "replace")
    try:
        if protocol == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                sock.sendto(payload, (host, port))
            return {"ok": True, "detail": f"udp {host}:{port}"}
        raw_sock = socket.create_connection((host, port), timeout=5)
        if protocol == "tls":
            raw_sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)
        try:
            raw_sock.sendall(payload)
        finally:
            try:
                raw_sock.close()
            except Exception:  # noqa: BLE001
                pass
        return {"ok": True, "detail": f"{protocol} {host}:{port}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"{type(exc).__name__}: {str(exc)[:240]}"}


def _send_async(fwd: Dict[str, Any], lines: List[str]) -> None:
    for line in lines:
        try:
            _send_raw(fwd, line)
        except Exception:  # noqa: BLE001
            pass


def _should_forward(fwd: Dict[str, Any], kind: str, severity: str = "") -> bool:
    if not fwd.get("enabled") or not str(fwd.get("host") or "").strip():
        return False
    if kind == "event":
        if not fwd.get("forward_events"):
            return False
        min_rank = SEVERITY_RANK.get(str(fwd.get("min_severity") or "medium").lower(), 2)
        return SEVERITY_RANK.get(str(severity or "info").lower(), 0) >= min_rank
    if kind == "incident":
        return bool(fwd.get("forward_incidents"))
    if kind == "action":
        return bool(fwd.get("forward_actions"))
    return False


def forward(db: Session, kind: str, message: str, severity: str = "info",
            hostname: str = "civicshield") -> int:
    """Queue a syslog line for an AiDR event/incident/action (best effort)."""
    try:
        if os.getenv("CIVICSHIELD_NO_THREADS", "").lower() in ("1", "true", "yes"):
            return 0
        fwd = _raw_settings(db)["forward"]
        if not _should_forward(fwd, kind, severity):
            return 0
        line = format_syslog(fwd, message, severity=severity, hostname=hostname)
        threading.Thread(target=_send_async, args=(dict(fwd), [line]),
                         daemon=True, name="cs-syslog").start()
        return 1
    except Exception:  # noqa: BLE001
        return 0


def forward_events(db: Session, events: List[Any]) -> int:
    """Batch-forward stored SecurityEvent rows matching the forward filter."""
    try:
        if os.getenv("CIVICSHIELD_NO_THREADS", "").lower() in ("1", "true", "yes"):
            return 0
        fwd = _raw_settings(db)["forward"]
        if not fwd.get("enabled") or not fwd.get("forward_events") or not str(fwd.get("host") or "").strip():
            return 0
        lines: List[str] = []
        for ev in events[:300]:
            sev = str(getattr(ev, "severity", "") or "info")
            if not _should_forward(fwd, "event", sev):
                continue
            msg = (f"{getattr(ev, 'source', '')} {getattr(ev, 'category', '')} "
                   f"{getattr(ev, 'action', '')} host={getattr(ev, 'hostname', '')} "
                   f"user={getattr(ev, 'username', '')} src={getattr(ev, 'src_ip', '')} "
                   f"{getattr(ev, 'message', '')}")
            lines.append(format_syslog(fwd, msg, severity=sev,
                                       hostname=getattr(ev, "hostname", "") or "civicshield"))
        if not lines:
            return 0
        threading.Thread(target=_send_async, args=(dict(fwd), lines),
                         daemon=True, name="cs-syslog-batch").start()
        return len(lines)
    except Exception:  # noqa: BLE001
        return 0


# ------------------------------------------------------------------ parser ---
def parse_syslog_line(line: str, default_host: str = "") -> Dict[str, Any]:
    """Parse one RFC 3164 / RFC 5424 syslog line into an AiDR event dict."""
    raw = str(line or "").strip()
    now = time.time()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return {
                    "ts": float(obj.get("ts") or now), "source": "syslog",
                    "category": str(obj.get("category") or "syslog"),
                    "severity": str(obj.get("severity") or "info"),
                    "action": str(obj.get("action") or "syslog_message"),
                    "hostname": str(obj.get("hostname") or default_host or ""),
                    "message": str(obj.get("message") or raw)[:4000],
                    "username": str(obj.get("username") or ""),
                    "src_ip": str(obj.get("src_ip") or ""),
                    "process": str(obj.get("process") or ""),
                    "raw": obj,
                }
        except ValueError:
            pass
    pri = 13  # user.notice
    body = raw
    m = _PRI_RE.match(raw)
    if m:
        try:
            pri = max(0, min(191, int(m.group(1))))
        except ValueError:
            pri = 13
        body = m.group(2).strip()
    facility = pri // 8
    syslog_sev = pri % 8
    sev_map = {0: "critical", 1: "critical", 2: "critical", 3: "high",
               4: "medium", 5: "low", 6: "info", 7: "info"}
    severity = sev_map.get(syslog_sev, "info")
    ts = now
    host = default_host
    app = ""
    fmt = "rfc5424"
    msg = body
    m5424 = _RFC5424_RE.match(body)
    if m5424 and m5424.group(1) == "1":
        fmt = "rfc5424"
        ts_txt, host_t, app_t, _proc, _msgid, _sd, msg = (
            m5424.group(2), m5424.group(3), m5424.group(4),
            m5424.group(5), m5424.group(6), m5424.group(7), m5424.group(8))
        if ts_txt and ts_txt != "-":
            try:
                ts = datetime.fromisoformat(ts_txt.replace("Z", "+00:00")).timestamp()
            except ValueError:
                ts = now
        host = "" if host_t in ("-", "") else host_t
        app = "" if app_t in ("-", "") else app_t
        if _sd != "-":
            msg = msg
    else:
        m3164 = _RFC3164_RE.match(body)
        if m3164:
            fmt = "rfc3164"
            stamp_t, host_t, app_t, _pid, msg = m3164.groups()
            host = host_t or host
            app = app_t or app
            try:
                dt = datetime.strptime(f"{datetime.now(timezone.utc).year} {stamp_t}",
                                       "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
                ts = dt.timestamp()
            except ValueError:
                ts = now
    return {
        "ts": ts, "source": "syslog", "category": "syslog", "severity": severity,
        "action": "syslog_message", "hostname": host or default_host or "",
        "process": app[:120], "message": str(msg or body)[:4000],
        "raw": {"pri": pri, "facility": facility, "syslog_severity": syslog_sev,
                "format": fmt, "app": app, "line": raw[:2000]},
    }


# ---------------------------------------------------------------------- API --
class SyslogTestIn(BaseModel):
    message: str = Field(default="", max_length=1500)


def _check_ingest_auth(request: Request, db: Session) -> bool:
    """Return True for admin session, False+raise for invalid/disabled token."""
    token = request.headers.get("x-syslog-token") or ""
    raw = _raw_settings(db)["ingest"]
    auth = request.headers.get("authorization")
    role = role_of(auth, request.headers.get("x-role"))
    if role == "admin" and not token:
        return True  # admin UI test path
    if not raw.get("enabled"):
        raise HTTPException(403, "syslog ingestion is disabled")
    expected = str(raw.get("token") or "")
    if not expected or not secrets.compare_digest(str(token), expected):
        raise HTTPException(401, "invalid syslog ingestion token")
    admin = False
    if role == "admin":
        admin = True
    return admin


@router.get("/settings")
def api_syslog_settings(request: Request, db: Session = Depends(get_db)):
    _actor_admin(request)
    return public_settings(db)


@router.patch("/settings")
def api_syslog_settings_patch(request: Request, patch: Dict[str, Any],
                              db: Session = Depends(get_db)):
    actor = _actor_admin(request)
    return update_settings(db, actor, patch or {})


@router.post("/test")
def api_syslog_test(request: Request, body: SyslogTestIn, db: Session = Depends(get_db)):
    actor = _actor_admin(request)
    raw = _raw_settings(db)
    fwd = raw["forward"]
    msg = body.message.strip() or "CivicShield syslog forwarding test message."
    line = format_syslog(fwd, msg, severity="medium", hostname="civicshield")
    if not fwd.get("host"):
        res = {"ok": False, "detail": "syslog_host_not_configured"}
    else:
        res = _send_raw(fwd, line)
    _audit(db, actor, "syslog.test.forward",
           f"ok={res.get('ok')} host={fwd.get('host')}:{fwd.get('port')} detail={str(res.get('detail') or '')[:240]}")
    return {"ok": bool(res.get("ok")), "detail": str(res.get("detail") or ""), "line": line}


@router.post("/ingest")
async def api_syslog_ingest(request: Request, db: Session = Depends(get_db)):
    from app.aidr import service as aidr_service
    _check_ingest_auth(request, db)
    raw_body = await request.body()
    if len(raw_body) > 512_000:
        raise HTTPException(413, "syslog payload too large (max 512 KB)")
    text = raw_body.decode("utf-8", "replace")
    ct = (request.headers.get("content-type") or "").lower()
    lines: List[str] = []
    json_items: List[Any] = []
    if "json" in ct or text.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(text or "{}")
        except ValueError:
            raise HTTPException(422, "invalid JSON syslog payload")
        if isinstance(data, dict) and isinstance(data.get("messages"), list):
            json_items = data["messages"]
        elif isinstance(data, list):
            json_items = data
        elif isinstance(data, dict):
            json_items = [data]
        for item in json_items[:500]:
            if isinstance(item, str):
                lines.append(item)
            elif isinstance(item, dict):
                lines.append(json.dumps(item))
    else:
        lines = [ln for ln in text.splitlines() if ln.strip()][:500]
    if not lines:
        raise HTTPException(422, "no syslog messages received")
    default_host = request.headers.get("x-syslog-host") or ""
    events = []
    for ln in lines:
        ev = parse_syslog_line(ln, default_host=default_host)
        if ev:
            events.append(ev)
    if not events:
        raise HTTPException(422, "no parseable syslog messages")
    result = aidr_service.ingest_events(db, events, actor="syslog", correlate=True)
    # Update ingest heartbeat stats.
    try:
        ingest = dict(_raw_settings(db)["ingest"])
        ingest["last_received_at"] = time.time()
        ingest["last_source"] = str(request.client.host if request.client else "")
        ingest["total_received"] = int(ingest.get("total_received") or 0) + int(result.get("received") or 0)
        governance.set_setting(db, "syslog.ingest", ingest, "syslog")
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, **result}
