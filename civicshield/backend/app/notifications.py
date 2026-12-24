"""Notification channels (email + SMS) and admin configuration API.

Settings are stored as AppSetting rows (no new tables):
  notifications.email  -> SMTP configuration + recipients
  notifications.sms    -> Twilio or generic webhook SMS configuration
  notifications.events -> which event classes trigger notifications

Secrets are write-only through the API: GET never returns the SMTP password or
SMS auth token, only boolean *_set flags. Saving a blank secret preserves it.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import smtplib
import ssl
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import governance
from app.database import get_db
from app.models.models import AuditEvent
from app.security import require_role, role_of

router = APIRouter(prefix="/api/notifications", tags=["notifications"])

EMAIL_DEFAULTS: Dict[str, Any] = {
    "enabled": False, "host": "", "port": 587, "username": "",
    "password": "", "from_address": "", "to": [], "security": "starttls",
}
SMS_DEFAULTS: Dict[str, Any] = {
    "enabled": False, "provider": "twilio", "account_sid": "", "auth_token": "",
    "from_number": "", "to": [], "webhook_url": "",
}
WEBHOOK_DEFAULTS: Dict[str, Any] = {
    "enabled": False, "url": "", "secret": "",
}
EVENT_DEFAULTS: Dict[str, bool] = {
    "incident_created": True, "incident_update": False, "high_critical": True,
    "pending_actions": True, "auto_actions": True,
}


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


def _actor(request: Request) -> str:
    auth = request.headers.get("authorization")
    x_role = request.headers.get("x-role")
    role = role_of(auth, x_role)
    require_role("admin", role)
    return governance.actor_of(auth, x_role, request.headers.get("x-user"))


def _recipients(value: Any) -> List[str]:
    if isinstance(value, (list, tuple)):
        items = [str(x) for x in value]
    else:
        items = re.split(r"[,;\n]+", str(value or ""))
    out: List[str] = []
    for item in items:
        text = item.strip()
        if text and text not in out:
            out.append(text)
    return out[:50]


def _raw_settings(db: Session) -> Dict[str, Any]:
    email = {**EMAIL_DEFAULTS, **(governance.get_setting(db, "notifications.email", {}) or {})}
    sms = {**SMS_DEFAULTS, **(governance.get_setting(db, "notifications.sms", {}) or {})}
    webhook = {**WEBHOOK_DEFAULTS, **(governance.get_setting(db, "notifications.webhook", {}) or {})}
    events = {**EVENT_DEFAULTS, **(governance.get_setting(db, "notifications.events", {}) or {})}
    email["to"] = _recipients(email.get("to"))
    sms["to"] = _recipients(sms.get("to"))
    events = {k: bool(events.get(k)) for k in EVENT_DEFAULTS}
    return {"email": email, "sms": sms, "webhook": webhook, "events": events}


def _email_ready(cfg: Dict[str, Any]) -> bool:
    return bool(cfg.get("host") and cfg.get("from_address") and cfg.get("to"))


def _sms_ready(cfg: Dict[str, Any]) -> bool:
    if cfg.get("provider") == "twilio":
        return bool(cfg.get("account_sid") and cfg.get("auth_token")
                    and cfg.get("from_number") and cfg.get("to"))
    if cfg.get("provider") == "webhook":
        return bool(cfg.get("webhook_url"))
    return False


def public_settings(db: Session) -> Dict[str, Any]:
    raw = _raw_settings(db)
    email = dict(raw["email"])
    email["password_set"] = bool(email.get("password"))
    email.pop("password", None)
    sms = dict(raw["sms"])
    sms["auth_token_set"] = bool(sms.get("auth_token"))
    sms.pop("auth_token", None)
    webhook = dict(raw["webhook"])
    webhook["secret_set"] = bool(webhook.get("secret"))
    webhook.pop("secret", None)
    return {
        "email": email, "sms": sms, "webhook": webhook, "events": raw["events"],
        "configured": {
            "email": bool(raw["email"].get("enabled") and _email_ready(raw["email"])),
            "sms": bool(raw["sms"].get("enabled") and _sms_ready(raw["sms"])),
            "webhook": bool(raw["webhook"].get("enabled") and str(raw["webhook"].get("url") or "").startswith(("http://", "https://"))),
        },
    }


def _validate_email(email: Dict[str, Any]) -> None:
    try:
        port = int(email.get("port") or 0)
    except (TypeError, ValueError):
        raise HTTPException(422, "email port must be an integer")
    if not (1 <= port <= 65535):
        raise HTTPException(422, "email port must be 1..65535")
    email["port"] = port
    security = str(email.get("security") or "starttls").lower()
    if security not in ("starttls", "ssl", "none"):
        raise HTTPException(422, "email security must be starttls, ssl or none")
    email["security"] = security
    for addr in email.get("to") or []:
        if "@" not in addr:
            raise HTTPException(422, f"invalid email recipient: {addr}")
    if "@" not in str(email.get("from_address") or ""):
        raise HTTPException(422, "email from_address must be a valid address")
    if email.get("enabled") and not _email_ready(email):
        raise HTTPException(422, "enabled email notifications require host, from_address and recipients")


def _validate_sms(sms: Dict[str, Any]) -> None:
    provider = str(sms.get("provider") or "twilio").lower()
    if provider not in ("twilio", "webhook"):
        raise HTTPException(422, "sms provider must be twilio or webhook")
    sms["provider"] = provider
    if provider == "twilio":
        if sms.get("enabled") and not _sms_ready(sms):
            raise HTTPException(422, "enabled Twilio SMS requires account_sid, auth_token, from_number and recipients")
    else:
        url = str(sms.get("webhook_url") or "").strip()
        if sms.get("enabled") and not url.startswith(("http://", "https://")):
            raise HTTPException(422, "enabled webhook SMS requires a http(s) webhook_url")


def _validate_webhook(wh: Dict[str, Any]) -> None:
    url = str(wh.get("url") or "").strip()
    if url and not url.startswith(("http://", "https://")):
        raise HTTPException(422, "webhook url must start with http:// or https://")
    if wh.get("enabled") and not url:
        raise HTTPException(422, "enabled webhook notifications require a url")


def update_settings(db: Session, actor: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    raw = _raw_settings(db)
    email = dict(raw["email"])
    sms = dict(raw["sms"])
    webhook = dict(raw["webhook"])
    events = dict(raw["events"])
    if isinstance(patch.get("email"), dict):
        inc = patch["email"]
        for key in ("enabled", "host", "username", "from_address"):
            if key in inc and inc[key] is not None:
                email[key] = str(inc[key]).strip()
        if "enabled" in inc:
            email["enabled"] = bool(inc["enabled"])
        if "port" in inc and inc["port"] is not None:
            email["port"] = inc["port"]
        if "security" in inc and inc["security"] is not None:
            email["security"] = str(inc["security"]).lower()
        if "to" in inc:
            email["to"] = _recipients(inc["to"])
        if inc.get("clear_password"):
            email["password"] = ""
        elif inc.get("password"):
            email["password"] = str(inc["password"])
        _validate_email(email)
    if isinstance(patch.get("sms"), dict):
        inc = patch["sms"]
        for key in ("provider", "account_sid", "from_number", "webhook_url"):
            if key in inc and inc[key] is not None:
                sms[key] = str(inc[key]).strip()
        if "enabled" in inc:
            sms["enabled"] = bool(inc["enabled"])
        if "to" in inc:
            sms["to"] = _recipients(inc["to"])
        if inc.get("clear_auth_token"):
            sms["auth_token"] = ""
        elif inc.get("auth_token"):
            sms["auth_token"] = str(inc["auth_token"])
        _validate_sms(sms)
    if isinstance(patch.get("webhook"), dict):
        inc = patch["webhook"]
        if "enabled" in inc:
            webhook["enabled"] = bool(inc["enabled"])
        if "url" in inc and inc["url"] is not None:
            webhook["url"] = str(inc["url"]).strip()
        if inc.get("clear_secret"):
            webhook["secret"] = ""
        elif inc.get("secret"):
            webhook["secret"] = str(inc["secret"])
        _validate_webhook(webhook)
    if isinstance(patch.get("events"), dict):
        for key in EVENT_DEFAULTS:
            if key in patch["events"]:
                events[key] = bool(patch["events"][key])
    governance.set_setting(db, "notifications.email", email, actor)
    governance.set_setting(db, "notifications.sms", sms, actor)
    governance.set_setting(db, "notifications.webhook", webhook, actor)
    governance.set_setting(db, "notifications.events", events, actor)
    _audit(db, actor, "notifications.settings.updated",
           f"email_enabled={email.get('enabled')} sms_enabled={sms.get('enabled')} "
           f"webhook_enabled={webhook.get('enabled')} provider={sms.get('provider')} "
           f"events={','.join(k for k, v in events.items() if v)}")
    return public_settings(db)


def send_email(cfg: Dict[str, Any], subject: str, body: str) -> Dict[str, Any]:
    if not _email_ready(cfg):
        return {"ok": False, "detail": "email_not_configured"}
    host = str(cfg.get("host") or "").strip()
    try:
        port = int(cfg.get("port") or 587)
    except (TypeError, ValueError):
        return {"ok": False, "detail": "invalid_port"}
    recipients = _recipients(cfg.get("to"))
    msg = EmailMessage()
    msg["Subject"] = str(subject or "CivicShield notification")[:200]
    msg["From"] = str(cfg.get("from_address") or "")
    msg["To"] = ", ".join(recipients)
    msg.set_content(str(body or "")[:10000])
    security = str(cfg.get("security") or "starttls").lower()
    try:
        if security == "ssl":
            server: Any = smtplib.SMTP_SSL(host, port, timeout=10,
                                           context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(host, port, timeout=10)
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
        try:
            if cfg.get("username"):
                server.login(str(cfg.get("username")), str(cfg.get("password") or ""))
            server.send_message(msg)
        finally:
            try:
                server.quit()
            except Exception:  # noqa: BLE001
                pass
        return {"ok": True, "detail": f"sent to {len(recipients)} recipient(s)"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"{type(exc).__name__}: {str(exc)[:240]}"}


def send_sms(cfg: Dict[str, Any], message: str) -> Dict[str, Any]:
    if not _sms_ready(cfg):
        return {"ok": False, "detail": "sms_not_configured"}
    provider = str(cfg.get("provider") or "twilio").lower()
    text = str(message or "")[:1500]
    try:
        if provider == "twilio":
            sid = str(cfg.get("account_sid") or "").strip()
            token = str(cfg.get("auth_token") or "").strip()
            url = f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(sid)}/Messages.json"
            auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
            sent = 0
            errors: List[str] = []
            for to in _recipients(cfg.get("to")):
                data = urllib.parse.urlencode({
                    "From": str(cfg.get("from_number") or ""),
                    "To": to, "Body": text,
                }).encode()
                req = urllib.request.Request(url, data=data, headers={
                    "Authorization": f"Basic {auth}",
                    "Content-Type": "application/x-www-form-urlencoded",
                })
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        if 200 <= resp.status < 300:
                            sent += 1
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{to}: {type(exc).__name__}")
            if sent:
                return {"ok": True, "detail": f"sent to {sent} recipient(s)" + (f"; errors: {errors[:2]}" if errors else "")}
            return {"ok": False, "detail": "; ".join(errors[:3]) or "twilio_send_failed"}
        url = str(cfg.get("webhook_url") or "").strip()
        payload = json.dumps({"to": _recipients(cfg.get("to")), "message": text}).encode()
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            if 200 <= resp.status < 300:
                return {"ok": True, "detail": "webhook accepted"}
            return {"ok": False, "detail": f"webhook returned HTTP {resp.status}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"{type(exc).__name__}: {str(exc)[:240]}"}


def send_webhook(cfg: Dict[str, Any], event: str, subject: str, body: str,
                 severity: str = "") -> Dict[str, Any]:
    url = str(cfg.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "detail": "webhook_not_configured"}
    payload = {"source": "civicshield", "event": event, "subject": str(subject or "")[:300],
               "body": str(body or "")[:6000], "severity": str(severity or ""),
               "timestamp": time.time()}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {"Content-Type": "application/json",
               "User-Agent": "CivicShield-Webhook/1.0",
               "X-CivicShield-Event": str(event or "")[:80]}
    secret = str(cfg.get("secret") or "")
    if secret:
        sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers["X-CivicShield-Signature"] = f"sha256={sig}"
    try:
        req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            if 200 <= resp.status < 300:
                return {"ok": True, "detail": f"webhook HTTP {resp.status}"}
            return {"ok": False, "detail": f"webhook returned HTTP {resp.status}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "detail": f"{type(exc).__name__}: {str(exc)[:240]}"}


def _should_send(events: Dict[str, bool], event: str, severity: str = "") -> bool:
    if event == "incident_update":
        return bool(events.get("incident_update") and str(severity).lower() in ("high", "critical"))
    if event == "incident_created":
        if events.get("incident_created"):
            return True
        return bool(events.get("high_critical") and str(severity).lower() in ("high", "critical"))
    if event == "pending_action":
        return bool(events.get("pending_actions"))
    if event == "auto_action":
        return bool(events.get("auto_actions"))
    return False


def _send_all(email_cfg: Dict[str, Any] | None, sms_cfg: Dict[str, Any] | None,
              webhook_cfg: Dict[str, Any] | None, event: str, subject: str,
              body: str, severity: str = "") -> None:
    if email_cfg:
        try:
            send_email(email_cfg, subject, body)
        except Exception:  # noqa: BLE001
            pass
    if sms_cfg:
        try:
            send_sms(sms_cfg, f"{subject}\n{body}"[:1200])
        except Exception:  # noqa: BLE001
            pass
    if webhook_cfg:
        try:
            send_webhook(webhook_cfg, event, subject, body, severity=severity)
        except Exception:  # noqa: BLE001
            pass


def dispatch(db: Session, event: str, subject: str, body: str, severity: str = "") -> bool:
    """Queue email/SMS/webhook notifications for an event (best effort, non-blocking)."""
    try:
        if os.getenv("CIVICSHIELD_NO_THREADS", "").lower() in ("1", "true", "yes"):
            return False
        raw = _raw_settings(db)
        if not _should_send(raw["events"], event, severity):
            return False
        email_cfg = raw["email"] if raw["email"].get("enabled") and _email_ready(raw["email"]) else None
        sms_cfg = raw["sms"] if raw["sms"].get("enabled") and _sms_ready(raw["sms"]) else None
        webhook_cfg = raw["webhook"] if raw["webhook"].get("enabled") and str(raw["webhook"].get("url") or "").startswith(("http://", "https://")) else None
        if not email_cfg and not sms_cfg and not webhook_cfg:
            return False
        threading.Thread(target=_send_all, args=(email_cfg, sms_cfg, webhook_cfg, event, subject, body, severity),
                         daemon=True, name="cs-notify").start()
        return True
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------- API
class NotificationTestIn(BaseModel):
    channel: str = Field(default="email")
    message: str = Field(default="", max_length=1500)


@router.get("/settings")
def api_notifications_get(request: Request, db: Session = Depends(get_db)):
    _actor(request)
    return public_settings(db)


@router.patch("/settings")
def api_notifications_patch(request: Request, patch: Dict[str, Any],
                            db: Session = Depends(get_db)):
    actor = _actor(request)
    return update_settings(db, actor, patch or {})


@router.post("/test")
def api_notifications_test(request: Request, body: NotificationTestIn,
                           db: Session = Depends(get_db)):
    actor = _actor(request)
    channel = str(body.channel or "").lower()
    if channel not in ("email", "sms", "webhook"):
        raise HTTPException(422, "channel must be email, sms or webhook")
    raw = _raw_settings(db)
    message = body.message.strip() or "CivicShield notification test — delivery is configured correctly."
    if channel == "email":
        res = send_email(raw["email"], "CivicShield email test", message)
    elif channel == "sms":
        res = send_sms(raw["sms"], message)
    else:
        res = send_webhook(raw["webhook"], "test", "CivicShield webhook test", message, severity="medium")
    _audit(db, actor, f"notifications.test.{channel}",
           f"ok={res.get('ok')} detail={str(res.get('detail') or '')[:300]}")
    return {"channel": channel, **res}
