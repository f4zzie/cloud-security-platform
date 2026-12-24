"""Login, sessions, throttling, passwords, users and the audit log."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from backend.app import models as m
from tests.app.conftest import PASSWORD, Client, Site

Build = Callable[..., FastAPI]


def test_cookie_attributes(fresh: Site) -> None:
    cookie = Client(fresh.app).login("viewer").headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Path=/" in cookie
    assert "Secure" not in cookie  # development only


def test_cookie_is_secure_in_production(build: Build) -> None:
    app = build(environment="production", secret_key="Zq8-kfW2pL0x_vN5tR7yB3mC9dH1sJ4gQ6")
    response = Client(app).login("viewer")
    assert "Secure" in response.headers["set-cookie"]
    assert response.headers["Strict-Transport-Security"]


def test_login_gives_no_hint_which_part_was_wrong(fresh: Site) -> None:
    client = Client(fresh.app)
    wrong, unknown = client.login("viewer", "not the password"), client.login("nobody", "not the password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"]["message"] == unknown.json()["error"]["message"]


def test_a_new_login_replaces_the_session(fresh: Site) -> None:
    client = Client(fresh.app, "viewer")
    first = client.http.cookies["cspm_session"]
    client.login("viewer")
    second = client.http.cookies["cspm_session"]
    assert first != second
    client.http.cookies.set("cspm_session", first, domain="testserver.local", path="/")
    old = Client(fresh.app)
    old.http.cookies.set("cspm_session", first)
    assert old.request("GET", "/auth/session").status_code == 401


def test_tokens_are_stored_hashed(fresh: Site) -> None:
    token = fresh.viewer.http.cookies["cspm_session"]
    with fresh.app.state.factory() as db:
        hashes = set(db.scalars(select(m.UserSession.token_hash)))
        passwords = set(db.scalars(select(m.User.password_hash)))
    assert token not in hashes and all(len(h) == 64 for h in hashes)
    assert all(p.startswith("$argon2id$") for p in passwords)


@pytest.mark.parametrize(
    "values",
    [
        {"last_seen_at": m.utcnow() - timedelta(minutes=31)},
        {"expires_at": m.utcnow() - timedelta(seconds=1)},
    ],
    ids=["idle", "absolute"],
)
def test_sessions_expire(fresh: Site, values: dict[str, Any]) -> None:
    assert fresh.viewer.request("GET", "/auth/session").status_code == 200
    with fresh.app.state.factory() as db:
        db.execute(update(m.UserSession).values(**values))
        db.commit()
    assert fresh.viewer.request("GET", "/auth/session").status_code == 401


def test_throttling_per_account(fresh: Site) -> None:
    client = Client(fresh.app)
    for _ in range(5):
        assert client.login("viewer", "wrong password").status_code == 401
    blocked = client.login("viewer")  # even with the right password
    assert blocked.status_code == 429
    assert 0 < int(blocked.headers["Retry-After"]) <= 30  # the first wait is short, later ones grow
    assert client.login("analyst").status_code == 200
    with fresh.app.state.factory() as db:
        past = m.utcnow() - timedelta(minutes=16)
        db.execute(update(m.LoginThrottle).values(last_at=past, blocked_until=past))
        db.commit()
    assert client.login("viewer").status_code == 200


def test_throttling_per_address(fresh: Site) -> None:
    client = Client(fresh.app)
    for number in range(25):
        assert client.login(f"someone{number}", "wrong password").status_code == 401
    assert client.login("viewer").status_code == 429


def test_clients_behind_a_proxy(build: Build) -> None:
    def status(app: FastAPI, forwarded: str, username: str) -> int:
        client = Client(app)
        client.http = TestClient(app, client=("192.0.2.5", 50000), headers={"X-Forwarded-For": forwarded})
        return int(client.login(username, "wrong password").status_code)

    # A client that is no trusted proxy cannot choose the address it is counted under.
    for proxies in ([], ["10.0.0.0/8"]):
        app = build(trusted_proxies=proxies)
        answers = [status(app, f"198.51.100.{n}", f"direct{len(proxies)}{n}") for n in range(26)]
        assert answers == [401] * 25 + [429]
    app = build(trusted_proxies=["192.0.2.0/24"])
    answers = [status(app, "198.51.100.7", f"behind{n}") for n in range(26)]
    assert answers == [401] * 25 + [429]
    assert status(app, "198.51.100.8", "somebody") == 401


def test_throttling_of_password_changes(fresh: Site) -> None:
    body = {"current_password": "a wrong guess", "new_password": "another-good-passphrase"}
    for _ in range(5):
        fresh.viewer.send("POST", "/auth/password", 422, json=body)
    fresh.viewer.send("POST", "/auth/password", 429, json={**body, "current_password": PASSWORD})


def test_password_change_ends_other_sessions(fresh: Site) -> None:
    first, second = Client(fresh.app, "viewer"), Client(fresh.app, "viewer")
    body = {"current_password": PASSWORD, "new_password": "another-good-passphrase"}
    first.send("POST", "/auth/password", 422, json={**body, "current_password": "wrong"})
    first.send("POST", "/auth/password", 422, json={**body, "new_password": "short"})
    first.send("POST", "/auth/password", 204, json=body)
    assert first.request("GET", "/auth/session").status_code == 200
    assert second.request("GET", "/auth/session").status_code == 401
    assert Client(fresh.app).login("viewer").status_code == 401
    assert Client(fresh.app).login("viewer", "another-good-passphrase").status_code == 200


def test_user_administration(fresh: Site) -> None:
    new = {"username": "New.User", "password": "a-long-enough-one", "role": "viewer"}
    created = fresh.admin.send("POST", "/users", 201, json=new)
    assert created["username"] == "new.user" and "password" not in str(created)
    fresh.admin.send("POST", "/users", 409, json=new)
    fresh.admin.send("POST", "/users", 422, json={**new, "username": "x2x", "role": "root"})
    fresh.admin.send(
        "POST", "/users", 422, json={**new, "username": "x2x", "password": "x2x-is-in-this-password"}
    )
    user = Client(fresh.app)
    assert user.login("new.user", "a-long-enough-one").status_code == 200
    fresh.admin.send("PATCH", f"/users/{created['id']}", 200, json={"role": "analyst"})
    assert user.request("GET", "/auth/session").status_code == 401  # rights change with a new login
    fresh.admin.send("PATCH", f"/users/{created['id']}", 200, json={"is_active": False})
    assert user.login("new.user", "a-long-enough-one").status_code == 401
    fresh.admin.send("PATCH", "/users/9999", 404, json={"role": "viewer"})


def test_the_last_administrator_stays(fresh: Site) -> None:
    admin = next(u for u in fresh.admin.get("/users")["items"] if u["role"] == "admin")
    fresh.admin.send("PATCH", f"/users/{admin['id']}", 409, json={"role": "viewer"})
    fresh.admin.send("PATCH", f"/users/{admin['id']}", 409, json={"is_active": False})


def test_audit_log_records_and_filters(fresh: Site) -> None:
    Client(fresh.app).login("viewer", "wrong password")
    fresh.admin.send(
        "POST", "/users", 201, json={"username": "audited", "password": "a-long-enough-one", "role": "viewer"}
    )
    log = fresh.admin.get("/audit", q="user.create")
    assert [(e["actor"], e["target"], e["details"]) for e in log["items"]] == [
        ("admin", "audited", {"role": "viewer"})
    ]
    assert log["items"][0]["request_id"]
    failures = fresh.admin.get("/audit", outcome="failure")["items"]
    assert failures[0]["action"] == "auth.login" and failures[0]["client"]
    assert "a-long-enough-one" not in str(fresh.admin.get("/audit", limit=200))
