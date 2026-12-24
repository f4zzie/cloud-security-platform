"""Login, session, password, users and the audit log."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select

from backend.app import models as m
from backend.app import security
from backend.app.config import Settings
from backend.app.deps import (
    COOKIE,
    DEVICE_COOKIE,
    Admin,
    AppSettings,
    Db,
    RowId,
    Viewer,
    check_origin,
    client_address,
)
from backend.app.services import audit, auth, queries

public = APIRouter(tags=["authentication"])
router = APIRouter(tags=["authentication"])

Role = Literal["viewer", "analyst", "admin"]


def _has_null(value: Any) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_has_null(v) for v in value.values())
    return isinstance(value, list) and any(_has_null(v) for v in value)


class Body(BaseModel):
    """Refuses unknown fields, and null characters, which PostgreSQL cannot store."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _no_null(cls, data: Any) -> Any:
        if _has_null(data):
            raise ValueError("text must not contain null characters")
        return data


class Credentials(Body):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(Body):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class NewUser(Body):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    role: Role


class UserChange(Body):
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(None, min_length=1, max_length=256)


def user_dict(user: m.User) -> dict[str, Any]:
    names = ("id", "username", "role", "is_active", "created_at", "last_login_at")
    return {n: getattr(user, n) for n in names}


def _session_body(user: m.User, csrf: str) -> dict[str, Any]:
    return {"user": {"username": user.username, "role": user.role}, "csrf_token": csrf}


def _set_cookie(response: Response, settings: Settings, name: str, value: str, seconds: int) -> None:
    response.set_cookie(
        name, value, max_age=seconds, httponly=True, samesite="strict",
        secure=bool(settings.cookie_secure), path="/",
    )  # fmt: skip


@public.post("/auth/login")
def login(
    body: Credentials, request: Request, response: Response, db: Db, settings: AppSettings
) -> dict[str, Any]:
    check_origin(request)
    user, token, device = auth.login(
        db,
        settings,
        body.username,
        body.password,
        client_address(request),
        request.cookies.get(COOKIE),
        request.cookies.get(DEVICE_COOKIE),
    )
    _set_cookie(response, settings, COOKIE, token, settings.session_absolute_hours * 3600)
    _set_cookie(response, settings, DEVICE_COOKIE, device, security.DEVICE_DAYS * 86400)
    return _session_body(user, security.csrf_token(settings.secret_key.get_secret_value(), token))


@router.get("/auth/session")
def current_session(caller: Viewer) -> dict[str, Any]:
    return _session_body(caller.user, caller.csrf)


@router.post("/auth/logout", status_code=204)
def logout(caller: Viewer, response: Response, db: Db) -> None:
    db.delete(caller.session)
    audit.record(db, caller.name, "auth.logout")
    db.commit()
    response.delete_cookie(COOKIE, path="/")


@router.post("/auth/password", status_code=204)
def change_password(
    body: PasswordChange, request: Request, caller: Viewer, db: Db, settings: AppSettings
) -> None:
    auth.change_password(
        db, settings, caller.session, body.current_password, body.new_password, client_address(request)
    )


@router.get("/users")
def users(_: Admin, db: Db) -> dict[str, Any]:
    return {"items": [user_dict(u) for u in db.scalars(select(m.User).order_by(m.User.username))]}


@router.post("/users", status_code=201)
def add_user(body: NewUser, caller: Admin, db: Db) -> dict[str, Any]:
    user = auth.create_user(db, body.username, body.password, body.role)
    audit.record(db, caller.name, "user.create", user.username, role=user.role)
    db.commit()
    return user_dict(user)


@router.patch("/users/{user_id}")
def change_user(user_id: RowId, body: UserChange, caller: Admin, db: Db) -> dict[str, Any]:
    return user_dict(auth.update_user(db, caller.user, user_id, body.role, body.is_active, body.password))


@router.get("/audit")
def audit_log(
    _: Admin,
    db: Db,
    q: Annotated[str, Query(max_length=200)] = "",
    outcome: Annotated[str, Query(max_length=16)] = "",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=10_000_000)] = 0,
) -> dict[str, Any]:
    e = m.AuditEvent
    query = select(e).order_by(e.id.desc())
    if q:
        query = query.where(queries.contains(q, e.actor, e.action, e.target))
    if outcome:
        query = query.where(e.outcome == outcome)
    rows, total = queries.page(db, query, limit, offset)
    names = ("id", "at", "actor", "action", "target", "outcome", "client", "request_id", "details")
    return {"items": [{n: getattr(r, n) for n in names} for r in rows], "total": total}
