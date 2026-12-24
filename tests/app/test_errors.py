"""Error shape, headers, configuration and the command line."""

from __future__ import annotations

import io
import json
import logging
import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app import cli
from backend.app.config import Settings, get_settings
from backend.app.logs import JsonFormatter, redact
from backend.app.main import SchemaOutdated, create_app
from collectors import fixture
from tests.app.conftest import PASSWORD, Client, Site, make_settings


def test_error_shape(fresh: Site) -> None:
    for response in (
        fresh.viewer.request("GET", "/scans/1"),
        fresh.viewer.request("GET", "/nothing"),
        fresh.viewer.request("GET", "/scans/abc"),
        fresh.viewer.request("PUT", "/scans"),
        fresh.admin.request("POST", "/users", content=b"{"),
    ):
        assert response.status_code >= 400
        error = response.json()["error"]
        assert set(error) == {"code", "message", "details", "request_id"}
        assert error["request_id"] == response.headers["X-Request-ID"]


def test_rejected_values_are_not_echoed(fresh: Site) -> None:
    body = {"username": "someone", "password": "p" * 300, "role": "viewer"}
    response = fresh.admin.request("POST", "/users", json=body)
    assert response.status_code == 422 and "ppp" not in response.text


ODD = ("\x00", "a\x00b", "%", "_", "\\", "'\"--", "\ufffd", "\U0001f600", "../../etc/passwd", " ")


def test_odd_parameters_never_cause_an_internal_error(demo: Site) -> None:
    """Every GET route with awkward text in each parameter, and ids no column can hold."""
    calls = 0
    for path, methods in demo.app.openapi()["paths"].items():
        parameters = methods.get("get", {}).get("parameters", [])
        inside = [p["name"] for p in parameters if p["in"] == "path"]
        for number in (2**31, 10**30, 0, -1):
            if any(name.endswith("_id") for name in inside):
                url = re.sub(r"{\w+}", str(number), path.removeprefix("/api/v1"))
                assert demo.admin.request("GET", url).status_code == 422, url
        for value in ODD:
            url = path.removeprefix("/api/v1").replace("{scan_id}", "2")
            url = re.sub(r"{\w+_id}", "1", url)
            url = re.sub(r"{\w+}", lambda _, v=value: quote(v, safe=""), url)
            query = {
                p["name"]: value
                for p in parameters
                if p["in"] == "query" and "integer" not in str(p["schema"])
            }
            for params in ({}, query, *({k: v} for k, v in query.items())):
                response = demo.admin.request("GET", url, params=params)
                assert response.status_code < 500, (url, params)
                calls += 1
    assert calls > 300


def test_null_characters_in_bodies_are_refused(fresh: Site) -> None:
    fresh.admin.send(
        "POST", "/users", 422, json={"username": "a\x00b", "password": PASSWORD, "role": "viewer"}
    )
    account = {"provider": "aws", "reference": "123456789012", "name": "a\x00b"}
    fresh.admin.send("POST", "/accounts", 422, json=account)
    assert Client(fresh.app).login("a\x00b", "x").status_code in (401, 422)
    files = {"file": ("x\x00.json", b"{}", "application/json")}
    fresh.analyst.send("POST", "/scans/upload", 422, files=files, data={"label": "a\x00b"})


def test_internal_errors_hide_details(
    fresh: Site, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def explode(*_: object, **__: object) -> None:
        raise RuntimeError("database password is hunter2")

    monkeypatch.setattr("backend.app.api.scans.queries.page", explode)
    response = fresh.viewer.request("GET", "/scans")
    assert response.status_code == 500
    assert "hunter2" not in response.text and response.json()["error"]["request_id"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_security_headers(fresh: Site) -> None:
    headers = fresh.viewer.request("GET", "/system").headers
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert "unsafe" not in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY" and headers["Cache-Control"] == "no-store"


def test_unknown_host_header_is_refused(fresh: Site) -> None:
    response = TestClient(fresh.app).get("/api/v1/health", headers={"Host": "evil.example"})
    assert response.status_code == 400


def test_health_is_public(fresh: Site) -> None:
    assert TestClient(fresh.app).get("/api/v1/health").json() == {"status": "ok"}


def test_frontend_files(build: Callable[..., FastAPI], tmp_path: Path) -> None:
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html>app")
    (tmp_path / "assets" / "a.js").write_text("1")
    client = TestClient(build(frontend_dist=tmp_path))
    assert "app" in client.get("/scans/3/paths").text
    assert client.get("/assets/a.js").status_code == 200
    for path in (
        "/..%2f..%2fetc%2fpasswd",
        "/assets/..%2f..%2f..%2fetc%2fpasswd",
        "/assets/%2e%2e/index.html",
    ):
        assert "root:" not in client.get(path).text
    assert client.get("/api/v1/nothing").status_code == 404


def test_missing_frontend_says_so(build: Callable[..., FastAPI], tmp_path: Path) -> None:
    response = TestClient(build(frontend_dist=tmp_path)).get("/")
    assert response.status_code == 404 and "not built" in response.json()["error"]["message"]


@pytest.mark.parametrize("secret", ["", "short", "a" * 64, "development-only-secret-not-for-real-use"])
def test_production_needs_a_strong_secret(secret: str) -> None:
    with pytest.raises(ValidationError, match="CSPM_SECRET_KEY"):
        make_settings("sqlite://", environment="production", secret_key=secret)


def test_defaults_are_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CSPM_SECRET_KEY", "Zq8-kfW2pL0x_vN5tR7yB3mC9dH1sJ4gQ6")
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.environment == "production" and settings.host == "127.0.0.1" and settings.cookie_secure
    assert "Zq8" not in repr(settings)


def test_the_server_refuses_an_outdated_schema(tmp_path: Path) -> None:
    app = create_app(make_settings(f"sqlite:///{tmp_path}/empty.db"), start_runner=False)
    with pytest.raises(SchemaOutdated, match="cspm migrate"), TestClient(app):
        pass


def test_logs_are_json_without_secrets() -> None:
    record = logging.LogRecord("x", logging.INFO, "", 0, "key AKIAIOSFODNN7EXAMPLE in %s", ("text",), None)
    record.password = "hunter2"
    entry = json.loads(JsonFormatter().format(record))
    assert "AKIAIOSFODNN7EXAMPLE" not in entry["message"] and entry["password"] == "[redacted]"
    assert "s3cret" not in redact("postgresql://user:s3cret@db/x")


# -- command line -------------------------------------------------------------------


@pytest.fixture
def shell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CSPM_ENVIRONMENT", "development")
    monkeypatch.setenv("CSPM_DATABASE_URL", f"sqlite:///{tmp_path}/cli.db")
    monkeypatch.setenv("CSPM_CHOKE_POINTS_VERIFIED", "1")
    monkeypatch.setenv("CSPM_ALLOWED_HOSTS", '["testserver"]')
    get_settings.cache_clear()
    yield tmp_path  # type: ignore[misc]
    get_settings.cache_clear()


def test_cli_first_steps(
    shell: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli.main(["create-admin", "root-user"]) == 1
    assert "cspm migrate" in capsys.readouterr().err
    assert cli.main(["migrate"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert cli.main(["create-admin", "root-user"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert cli.main(["create-admin", "root-user"]) == 0
    assert PASSWORD not in capsys.readouterr().out
    assert cli.main(["create-admin", "second", "--generate"]) == 0
    password = capsys.readouterr().out.split("(shown once): ")[1].strip()
    with TestClient(create_app(get_settings(), start_runner=False)) as client:
        assert Client(client.app).login("second", password).status_code == 200  # type: ignore[arg-type]


def test_cli_import(shell: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["migrate"]) == 0
    snapshot = Path(fixture.__file__).parent / "fixtures" / "meridian-week-1.json"
    assert cli.main(["import", "snapshot", str(snapshot)]) == 0
    assert "Stored as scan 1" in capsys.readouterr().out
    bad = shell / "bad.json"
    bad.write_text("{")
    assert cli.main(["import", "prowler", str(bad)]) == 1
    assert cli.main(["import", "snapshot", str(shell / "missing.json")]) == 1
    assert capsys.readouterr().err.count("error:") == 2


def test_cli_reports_configuration_errors_without_values(
    shell: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CSPM_ENVIRONMENT", "production")
    monkeypatch.setenv("CSPM_SECRET_KEY", "weak-value")
    get_settings.cache_clear()
    assert cli.main(["migrate"]) == 2
    err = capsys.readouterr().err
    assert "CSPM_SECRET_KEY" in err and "weak-value" not in err
