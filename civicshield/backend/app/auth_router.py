"""Authentication endpoints: login/logout/status and admin user management."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import auth, governance
from app.database import get_db
from app.models.models import AuditEvent, AuthSession, User
from app.security import require_role, role_of

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserCreateIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=256)
    role: str = Field(default="viewer")


class UserUpdateIn(BaseModel):
    role: Optional[str] = None
    password: Optional[str] = Field(default=None, min_length=8, max_length=256)


def _current(request: Request):
    return auth.current_identity.get()


@router.get("/status")
def auth_status(db: Session = Depends(get_db)):
    ident = _current(None)
    return {
        "auth_mode": auth.auth_mode(),
        "users_configured": db.query(User).count() > 0,
        "authenticated": bool(ident),
        "username": ident.get("username") if ident else None,
        "role": ident.get("role") if ident else None,
    }


@router.post("/login")
def auth_login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    client_ip = ""
    try:
        fwd = request.headers.get("x-forwarded-for", "")
        client_ip = (fwd.split(",")[0].strip() if fwd else
                     (request.client.host if request.client else ""))
    except Exception:  # noqa: BLE001
        client_ip = ""
    user = auth.authenticate(db, body.username, body.password)
    if user is None:
        db.add(AuditEvent(actor="anonymous", action="auth.login_failed",
                          detail=f"username={body.username[:64]}"))
        db.commit()
        try:
            from app.aidr import service as aidr_service
            aidr_service.console_auth_event(db, body.username, "failure", client_ip)
        except Exception:  # noqa: BLE001
            pass
        raise HTTPException(401, "invalid username or password")
    session = auth.create_session(db, user, actor=user.username)
    try:
        from app.aidr import service as aidr_service
        aidr_service.console_auth_event(db, user.username, "success", client_ip)
    except Exception:  # noqa: BLE001
        pass
    return {"token": session["token"], "username": session["username"],
            "role": session["role"], "expires_at": session["expires_at"]}


@router.post("/logout")
def auth_logout(request: Request, db: Session = Depends(get_db)):
    token = auth.bearer_token(request.headers.get("authorization"))
    ident = _current(request)
    if not token or not ident:
        raise HTTPException(401, "not authenticated")
    auth.revoke_token(db, token, actor=ident.get("username", ""))
    return {"ok": True}


@router.get("/users")
def auth_users(request: Request, db: Session = Depends(get_db),
               authorization: str | None = Header(default=None),
               x_role: str | None = Header(default=None)):
    require_role("admin", role_of(authorization, x_role))
    rows = db.query(User).order_by(User.id).all()
    return [{"id": u.id, "username": u.username, "role": u.role,
             "created_at": u.created_at} for u in rows]


@router.post("/users", status_code=201)
def auth_user_create(body: UserCreateIn, request: Request, db: Session = Depends(get_db),
                     authorization: str | None = Header(default=None),
                     x_role: str | None = Header(default=None),
                     x_user: str | None = Header(default=None)):
    role = role_of(authorization, x_role)
    require_role("admin", role)
    actor = governance.actor_of(authorization, x_role, x_user)
    try:
        user = auth.create_user(db, body.username, body.password, body.role, actor=actor)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return {"id": user.id, "username": user.username, "role": user.role}


@router.patch("/users/{username}")
def auth_user_update(username: str, body: UserUpdateIn, request: Request,
                     db: Session = Depends(get_db),
                     authorization: str | None = Header(default=None),
                     x_role: str | None = Header(default=None),
                     x_user: str | None = Header(default=None)):
    role = role_of(authorization, x_role)
    require_role("admin", role)
    actor = governance.actor_of(authorization, x_role, x_user)
    target = db.query(User).filter(User.username == username).first()
    if target is None:
        raise HTTPException(404, "user not found")
    if body.role is not None and body.role != "admin" and target.role == "admin":
        admins = db.query(User).filter(User.role == "admin").count()
        if admins <= 1:
            raise HTTPException(409, "cannot remove the last administrator")
    try:
        user = auth.configure_user(db, username, role=body.role, password=body.password, actor=actor)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return {"id": user.id, "username": user.username, "role": user.role}
