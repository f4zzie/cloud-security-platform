"""Users, login with throttling, and server-side sessions."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.app import security
from backend.app.config import Settings
from backend.app.errors import Conflict, Invalid, NotAuthenticated, NotFound, TooManyRequests
from backend.app.models import User, UserSession, utcnow
from backend.app.services import audit, throttle

_USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]")
_TOUCH = timedelta(seconds=60)  # last_seen_at is written at most this often


def create_user(db: Session, username: str, password: str, role: str) -> User:
    name = username.strip().lower()
    if not _USERNAME.fullmatch(name):
        raise Invalid("The user name must have 3 to 64 letters, digits, dots, dashes or underscores.")
    if role not in security.ROLES:
        raise Invalid("The role must be viewer, analyst or admin.")
    if problem := security.password_problem(password, name):
        raise Invalid(problem)
    if db.scalar(select(User.id).where(User.username == name)):
        raise Conflict("A user with this name exists already.")
    user = User(username=name, password_hash=security.hash_password(password), role=role, is_active=True)
    db.add(user)
    db.flush()
    return user


def _reserve(
    db: Session, settings: Settings, limits: list[throttle.Limit], name: str, action: str, client: str
) -> None:
    """Count the attempt before the password is checked, or refuse it."""
    if wait := throttle.reserve(db, limits, timedelta(minutes=settings.login_window_minutes), utcnow()):
        audit.record(db, name, action, outcome="throttled", client=client)
        db.commit()
        raise TooManyRequests(
            f"Too many failed attempts. Try again in {wait} seconds.", headers={"Retry-After": str(wait)}
        )


def login(
    db: Session,
    settings: Settings,
    username: str,
    password: str,
    client: str,
    previous: str | None,
    device_cookie: str | None = None,
) -> tuple[User, str, str]:
    """Check the password and open a new session. Any session the browser had is closed.

    Returns the user, the session token and the value of the device cookie.
    """
    name = username.strip().lower()[:64]
    secret = settings.secret_key.get_secret_value()
    window = timedelta(minutes=settings.login_window_minutes)
    user = db.scalar(select(User).where(User.username == name))
    device = security.known_device(secret, device_cookie, user.id, user.password_hash) if user else None
    limits = throttle.login_limits(name, client, device, settings.login_max_failures, window)
    _reserve(db, settings, limits, name, "auth.login", client)
    valid = security.verify_password(password, user.password_hash if user else None)
    if user is None or not valid or not user.is_active:
        audit.record(db, name, "auth.login", outcome="failure", client=client)
        db.commit()
        raise NotAuthenticated("The user name or password is wrong.")
    now = utcnow()
    throttle.release(db, limits)
    throttle.prune(db, window, now)
    if previous:
        db.execute(delete(UserSession).where(UserSession.token_hash == security.token_hash(secret, previous)))
    db.execute(delete(UserSession).where(UserSession.expires_at < now))
    token = security.new_token()
    db.add(
        UserSession(
            token_hash=security.token_hash(secret, token),
            user_id=user.id,
            expires_at=now + timedelta(hours=settings.session_absolute_hours),
        )
    )
    user.last_login_at = now
    audit.record(db, name, "auth.login", client=client)
    db.commit()
    return user, token, security.new_device(secret, user.id, user.password_hash)


def unlock(db: Session, actor: str, username: str) -> int:
    """For the operator at the host: end every login wait of a user name."""
    name = username.strip().lower()[:64]
    count = throttle.unlock(db, name)
    audit.record(db, actor, "auth.unlock", name, cleared=count)
    db.commit()
    return count


def resolve(db: Session, settings: Settings, token: str) -> UserSession | None:
    """The live session for a cookie, or None if it is unknown, idle too long or expired."""
    secret = settings.secret_key.get_secret_value()
    session = db.scalar(
        select(UserSession).where(UserSession.token_hash == security.token_hash(secret, token))
    )
    if session is None:
        return None
    now = utcnow()
    idle = session.last_seen_at + timedelta(minutes=settings.session_idle_minutes)
    if now >= min(idle, session.expires_at) or not session.user.is_active:
        db.delete(session)
        db.commit()
        return None
    if now - session.last_seen_at > _TOUCH:
        session.last_seen_at = now
        db.commit()
    return session


def end_sessions(db: Session, user_id: int, keep: int | None = None) -> None:
    query = delete(UserSession).where(UserSession.user_id == user_id)
    db.execute(query.where(UserSession.id != keep) if keep is not None else query)


def change_password(
    db: Session, settings: Settings, session: UserSession, current: str, new: str, client: str
) -> None:
    user = session.user
    # Limited per session: a stolen one cannot guess freely, nor block the owner's other sessions.
    window = timedelta(minutes=settings.login_window_minutes)
    limits = [throttle.Limit(f"password:{session.id}", settings.login_max_failures, window, True)]
    _reserve(db, settings, limits, user.username, "auth.password_change", client)
    if not security.verify_password(current, user.password_hash):
        audit.record(db, user.username, "auth.password_change", outcome="failure")
        db.commit()
        raise Invalid("The current password is wrong.")
    throttle.release(db, limits)
    db.commit()
    if problem := security.password_problem(new, user.username):
        raise Invalid(problem)
    user.password_hash = security.hash_password(new)
    end_sessions(db, user.id, keep=session.id)
    audit.record(db, user.username, "auth.password_change")
    db.commit()


def update_user(
    db: Session, actor: User, user_id: int, role: str | None, is_active: bool | None, password: str | None
) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise NotFound("There is no such user.")
    loses_admin = (role is not None and role != "admin") or is_active is False
    if user.role == "admin" and user.is_active and loses_admin:
        # Lock the rows, so that two parallel requests cannot remove the last two administrators.
        admins = select(User.id).where(User.role == "admin", User.is_active.is_(True)).with_for_update()
        if set(db.scalars(admins)) <= {user.id}:
            raise Conflict("This is the last active administrator.")
    changed: dict[str, Any] = {}
    if role is not None and role != user.role:
        user.role = changed["role"] = role
    if is_active is not None and is_active != user.is_active:
        user.is_active = changed["is_active"] = is_active
    if password is not None:
        if problem := security.password_problem(password, user.username):
            raise Invalid(problem)
        user.password_hash = security.hash_password(password)
        changed["password"] = "reset"  # noqa: S105 - a note, not a value
    if changed:
        end_sessions(db, user.id)  # new rights start with a new login
        audit.record(db, actor.username, "user.update", user.username, **changed)
    db.commit()
    return user
