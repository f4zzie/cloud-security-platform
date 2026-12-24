"""Password hashing and session tokens."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

ROLES = ("viewer", "analyst", "admin")
MIN_PASSWORD_LENGTH = 12
DEVICE_DAYS = 90
MAX_PASSWORD_LENGTH = 256

_hasher = PasswordHasher()
# Verified when the user does not exist, so that both cases take the same time.
_DUMMY = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def password_problem(password: str, username: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"The password must have at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"The password may have at most {MAX_PASSWORD_LENGTH} characters."
    if len(set(password)) < 5:
        return "The password uses too few different characters."
    if username.lower() in password.lower():
        return "The password must not contain the user name."
    return None


def new_token() -> str:
    return secrets.token_urlsafe(32)


def _mac(secret: str, purpose: str, value: str) -> str:
    return hmac.new(secret.encode(), f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()


def token_hash(secret: str, token: str) -> str:
    """What the database stores. A leaked database gives no usable sessions."""
    return _mac(secret, "session", token)


def csrf_token(secret: str, token: str) -> str:
    """Bound to the session, so it needs no storage and changes at every login."""
    return _mac(secret, "csrf", token)


def _device_mac(secret: str, owner: str, body: str) -> str:
    return hmac.new(secret.encode(), f"device|{owner}|{body}".encode(), hashlib.sha256).hexdigest()


def new_device(secret: str, user_id: object, password_hash: str) -> str:
    """Marks a browser that signed in. It grants nothing except its own login limit, and ends with the password."""
    body = f"{int(time.time())}.{secrets.token_urlsafe(12)}"
    return f"{body}.{_device_mac(secret, f'{user_id}|{password_hash}', body)}"


def known_device(secret: str, cookie: str | None, user_id: object, password_hash: str) -> str | None:
    """The identifier inside a genuine, recent device cookie of this very user."""
    issued, _, rest = (cookie or "")[:200].partition(".")
    nonce, _, mac = rest.partition(".")
    if not (issued.isascii() and issued.isdigit() and nonce):
        return None
    if not same(mac, _device_mac(secret, f"{user_id}|{password_hash}", f"{issued}.{nonce}")):
        return None
    return nonce if time.time() - int(issued) < DEVICE_DAYS * 86400 else None


def same(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode(), right.encode())
