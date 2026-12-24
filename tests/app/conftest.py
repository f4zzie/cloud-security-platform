"""The real application on SQLite and, if CSPM_TEST_POSTGRES_URL is set, on PostgreSQL.

One seeded database per backend is built once; each test module works on its own copy.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from backend.app import cli
from backend.app.config import Settings, get_settings
from backend.app.db import create_db_engine, migrate, session_factory
from backend.app.main import create_app
from backend.app.services import auth

PASSWORD = "correct-horse-battery"
API = "/api/v1"
ROLES = ("viewer", "analyst", "admin")


@dataclass
class Backend:
    """Creates, copies and drops databases of one kind."""

    kind: str
    base: str  # directory or server URL
    created: list[str] = field(default_factory=list)

    def _name(self) -> str:
        return f"cspm_test_{uuid.uuid4().hex[:12]}"

    def _admin(self, statement: str) -> None:
        engine = create_engine(
            make_url(self.base).set(drivername="postgresql+psycopg"), isolation_level="AUTOCOMMIT"
        )
        with engine.connect() as connection:
            connection.execute(text(statement))
        engine.dispose()

    def new(self, template: str | None = None) -> str:
        name = self._name()
        if self.kind == "sqlite":
            path = Path(self.base) / f"{name}.db"
            if template:
                source_path = make_url(template).database or ""
                with closing(sqlite3.connect(source_path)) as connection:
                    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                shutil.copyfile(source_path, path)
            return f"sqlite:///{path}"
        if template:  # the command line that filled it keeps a pooled connection
            in_use = f"datname = '{make_url(template).database}'"
            self._admin(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE {in_use}")
        source = f' TEMPLATE "{make_url(template).database}"' if template else ""
        self._admin(f'CREATE DATABASE "{name}"{source}')
        self.created.append(name)
        return make_url(self.base).set(database=name).render_as_string(hide_password=False)

    def drop(self, url: str) -> None:
        name = make_url(url).database or ""
        if self.kind == "sqlite":
            for suffix in ("", "-wal", "-shm"):
                Path(name + suffix).unlink(missing_ok=True)
        elif name in self.created:
            self._admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
            self.created.remove(name)

    def close(self) -> None:
        for name in list(self.created):
            self._admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture(scope="session", params=["sqlite", pytest.param("postgresql", marks=pytest.mark.postgres)])
def backend(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Backend]:
    if request.param == "sqlite":
        yield Backend("sqlite", str(tmp_path_factory.mktemp("db")))
        return
    url = os.environ.get("CSPM_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("CSPM_TEST_POSTGRES_URL is not set")
    item = Backend("postgresql", url)
    yield item
    item.close()


@pytest.fixture(scope="session")
def empty_template(backend: Backend) -> str:
    """Migrated, with one user per role."""
    url = backend.new()
    engine = create_db_engine(url)
    migrate(engine)
    with session_factory(engine)() as db:
        for role in ROLES:
            auth.create_user(db, role, PASSWORD, role)
        db.commit()
    engine.dispose()
    return url


@pytest.fixture(scope="session")
def demo_template(backend: Backend, empty_template: str) -> str:
    url = backend.new(empty_template)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("CSPM_ENVIRONMENT", "development")
        patch.setenv("CSPM_DATABASE_URL", url)
        patch.setenv("CSPM_CHOKE_POINTS_VERIFIED", "3")
        get_settings.cache_clear()
        assert cli.main(["seed-demo"]) == 0
    get_settings.cache_clear()
    return url


def make_settings(url: str, **values: Any) -> Settings:
    defaults: dict[str, Any] = {
        "environment": "development",
        "database_url": url,
        "allowed_hosts": ["testserver"],
        "choke_points_verified": 2,
        "login_max_failures": 5,
        "max_upload_mb": 2,
        "live_scans": True,
    }
    return Settings(_env_file=None, **{**defaults, **values})  # type: ignore[call-arg]


class Client:
    """A browser stand-in: keeps the cookie and sends the CSRF token."""

    def __init__(self, app: FastAPI, role: str | None = None) -> None:
        self.http = TestClient(app, raise_server_exceptions=False)
        self.csrf = ""
        if role:
            response = self.login(role)
            assert response.status_code == 200, response.text

    def login(self, username: str, password: str = PASSWORD) -> Any:
        response = self.http.post(f"{API}/auth/login", json={"username": username, "password": password})
        if response.status_code == 200:
            self.csrf = response.json()["csrf_token"]
        return response

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        headers = {"X-CSRF-Token": self.csrf, **kwargs.pop("headers", {})}
        return self.http.request(method, f"{API}{path}", headers=headers, **kwargs)

    def get(self, path: str, **params: Any) -> Any:
        response = self.request("GET", path, params=params)
        assert response.status_code == 200, response.text
        return response.json()

    def send(self, method: str, path: str, status: int, **kwargs: Any) -> Any:
        response = self.request(method, path, **kwargs)
        assert response.status_code == status, f"{response.status_code}: {response.text}"
        return (
            response.json() if response.content and "json" in response.headers["content-type"] else response
        )


@dataclass
class Site:
    app: FastAPI
    clients: dict[str, Client]

    def __getattr__(self, role: str) -> Client:
        return self.clients[role]

    def work(self) -> None:
        """Do the queued scans and analyses now, in this thread."""
        self.app.state.runner.run_all()


def _site(url: str, **settings: Any) -> Iterator[Site]:
    app = create_app(make_settings(url, **settings), start_runner=False)
    with TestClient(app):
        yield Site(app, {role: Client(app, role) for role in ROLES})


@pytest.fixture(scope="module")
def demo(backend: Backend, demo_template: str) -> Iterator[Site]:
    """The demo organisation: two scans and imported scanner results."""
    url = backend.new(demo_template)
    yield from _site(url)
    backend.drop(url)


@pytest.fixture
def fresh(backend: Backend, empty_template: str) -> Iterator[Site]:
    """No scans yet; private to one test."""
    url = backend.new(empty_template)
    yield from _site(url)
    backend.drop(url)


@pytest.fixture
def build(backend: Backend, empty_template: str) -> Iterator[Callable[..., FastAPI]]:
    """Creates applications with other settings on an empty database."""
    open_clients: list[TestClient] = []
    urls: list[str] = []

    def make(**settings: Any) -> FastAPI:
        urls.append(backend.new(empty_template))
        start = settings.pop("start_runner", False)
        app = create_app(make_settings(urls[-1], **settings), start_runner=start)
        client = TestClient(app)
        client.__enter__()
        open_clients.append(client)
        return app

    yield make
    for client in open_clients:
        client.__exit__(None, None, None)
    for url in urls:
        backend.drop(url)
