"""Real local authentication: PBKDF2 passwords, signed revocable sessions, RBAC.

Modes (CIVICSHIELD_AUTH_MODE):
  - "demo"  : legacy X-Role / X-User headers (default; tests/local demo).
  - "local" : every /api/* request (except health, login, status and the
              per-agent AVDS protocol) must carry a valid Bearer token created
              by POST /api/auth/login. X-Role is ignored by the middleware.
Tokens are HMAC-SHA256 signed and backed by an auth_sessions row so logout /
revocation takes effect immediately. The signing secret comes from
CIVICSHIELD_SECRET_KEY or a persisted 0600 file in the data directory.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.models import AuthSession, AuditEvent, User

PBKDF2_ITERATIONS = 200_000
SESSION_HOURS_DEFAULT = 12.0
VALID_ROLES = ("viewer", "operator", "admin")
current_identity: ContextVar[Optional[Dict[str, Any]]] = ContextVar("cs_identity", default=None)


def auth_mode() -> str:
    mode = (os.environ.get("CIVICSHIELD_AUTH_MODE") or "demo").strip().lower()
    return "local" if mode in ("local", "required", "production") else "demo"


def _secret_path() -> Path:
    explicit = os.environ.get("CIVICSHIELD_SECRET_KEY_FILE")
    if explicit:
        return Path(explicit)
    data_dir = os.environ.get("CIVICSHIELD_DATA_DIR")
    if data_dir:
        return Path(data_dir) / "auth_secret.key"
    if os.environ.get("VERCEL"):
        return Path("/tmp/auth_secret.key")
    return Path(__file__).resolve().parent.parent / "data" / "auth_secret.key"


_SECRET_CACHE: Dict[str, str] = {}


def secret_key() -> str:
    env = os.environ.get("CIVICSHIELD_SECRET_KEY")
    if env:
        return env
    path = _secret_path()
    key = str(path)
    if key in _SECRET_CACHE:
        return _SECRET_CACHE[key]
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        value = path.read_text(encoding="utf-8").strip()
        if value:
            _SECRET_CACHE[key] = value
            return value
    value = secrets.token_hex(32)
    path.write_text(value, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    _SECRET_CACHE[key] = value
    return value


def reset_secret_cache() -> None:
    _SECRET_CACHE.clear()


# ---------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    if not password or len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters_s, salt, digest = str(stored or "").split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"),
                                 salt.encode("ascii"), int(iters_s))
        return hmac.compare_digest(dk.hex(), digest)
    except Exception:  # noqa: BLE001
        return False


# ------------------------------------------------------------------- tokens
def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(payload_b64: str) -> str:
    return hmac.new(secret_key().encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()


def session_ttl_seconds() -> int:
    try:
        hours = float(os.environ.get("CIVICSHIELD_SESSION_HOURS", SESSION_HOURS_DEFAULT))
    except ValueError:
        hours = SESSION_HOURS_DEFAULT
    return int(max(0.25, min(168.0, hours)) * 3600)


def create_session(db: Session, user: User, actor: str = "") -> Dict[str, Any]:
    now = time.time()
    exp = now + session_ttl_seconds()
    jti = secrets.token_hex(16)
    payload = {"v": 1, "jti": jti, "sub": user.username, "role": user.role or "viewer",
               "iat": now, "exp": exp}
    pb = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    token = f"{pb}.{_sign(pb)}"
    db.add(AuthSession(jti=jti, username=user.username, role=user.role or "viewer",
                       created_at=now, expires_at=exp, revoked=0, last_seen=now))
    db.add(AuditEvent(actor=actor or user.username, action="auth.login",
                      detail=f"user={user.username} role={user.role}"))
    db.commit()
    return {"token": token, "username": user.username, "role": user.role or "viewer",
            "expires_at": exp, "jti": jti}


def decode_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        pb, sig = str(token or "").strip().split(".", 1)
        if not hmac.compare_digest(sig, _sign(pb)):
            return None
        payload = json.loads(_b64d(pb).decode("utf-8"))
        if not isinstance(payload, dict) or payload.get("v") != 1:
            return None
        if float(payload.get("exp", 0)) <= time.time():
            return None
        if payload.get("role") not in VALID_ROLES or not payload.get("jti") or not payload.get("sub"):
            return None
        return payload
    except Exception:  # noqa: BLE001
        return None


def verify_token(db: Session, token: str) -> Optional[Dict[str, Any]]:
    payload = decode_token(token)
    if not payload:
        return None
    row = db.query(AuthSession).filter(AuthSession.jti == payload["jti"]).first()
    if row is None or row.revoked or row.expires_at <= time.time():
        return None
    # Keep token claims aligned with server-side session record.
    if row.username != payload["sub"] or row.role != payload["role"]:
        return None
    row.last_seen = time.time()
    try:
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
    return {"username": row.username, "role": row.role, "jti": row.jti,
            "exp": row.expires_at, "auth": "local"}


def revoke_token(db: Session, token: str, actor: str = "") -> bool:
    payload = decode_token(token)
    if not payload:
        return False
    row = db.query(AuthSession).filter(AuthSession.jti == payload["jti"]).first()
    if row is None:
        return False
    row.revoked = 1
    db.add(AuditEvent(actor=actor or row.username, action="auth.logout",
                      detail=f"user={row.username} jti={row.jti}"))
    db.commit()
    return True


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = str(authorization).strip().split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip() or None
    return None


# --------------------------------------------------------------- users / bootstrap
def create_user(db: Session, username: str, password: str, role: str = "viewer",
                actor: str = "system") -> User:
    username = str(username or "").strip()[:64]
    if not username or len(username) < 3:
        raise ValueError("username must be at least 3 characters")
    role = (role or "viewer").strip().lower()
    if role not in VALID_ROLES:
        raise ValueError("role must be viewer, operator or admin")
    if db.query(User).filter(User.username == username).first() is not None:
        raise ValueError("username already exists")
    user = User(username=username, password_hash=hash_password(password), role=role,
                created_at=time.time())
    db.add(user)
    db.add(AuditEvent(actor=actor, action="auth.user_created",
                      detail=f"username={username} role={role}"))
    db.commit()
    db.refresh(user)
    return user


def authenticate(db: Session, username: str, password: str) -> Optional[User]:
    user = db.query(User).filter(User.username == str(username or "").strip()).first()
    if user is None or not verify_password(password, user.password_hash):
        # Constant-ish work for unknown users to avoid trivial user enumeration.
        if user is None:
            hashlib.pbkdf2_hmac("sha256", str(password or "").encode("utf-8"), b"missing-user-salt", PBKDF2_ITERATIONS)
        return None
    return user


def bootstrap_admin(db: Session) -> Optional[User]:
    """Create the initial admin from env when no users exist yet."""
    username = (os.environ.get("CIVICSHIELD_ADMIN_USER") or "admin").strip()
    password = os.environ.get("CIVICSHIELD_ADMIN_PASSWORD") or ""
    if not password:
        return None
    if db.query(User).count() > 0:
        return None
    try:
        return create_user(db, username, password, "admin", actor="bootstrap")
    except ValueError:
        return None


def configure_user(db: Session, username: str, *, role: Optional[str] = None,
                   password: Optional[str] = None, actor: str = "system") -> User:
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise ValueError("user not found")
    if role is not None:
        role = role.strip().lower()
        if role not in VALID_ROLES:
            raise ValueError("role must be viewer, operator or admin")
        user.role = role
    if password is not None:
        user.password_hash = hash_password(password)
    # Revoke existing sessions when credentials or role change.
    db.query(AuthSession).filter(AuthSession.username == username,
                                 AuthSession.revoked == 0).update({"revoked": 1})
    db.add(AuditEvent(actor=actor, action="auth.user_updated",
                      detail=f"username={username} role={user.role} password_changed={password is not None}"))
    db.commit()
    db.refresh(user)
    return user
