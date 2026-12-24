"""Every route is called without a session, with too low a role and without a CSRF token."""

from __future__ import annotations

import re
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute

from backend.app.main import API, PUBLIC_ROUTES, create_app
from tests.app.conftest import Client, Site, make_settings

# The lowest role of every route. A new route fails the test until it is added here on purpose.
MINIMUM = {
    ("GET", "/auth/session"): "viewer",
    ("POST", "/auth/logout"): "viewer",
    ("POST", "/auth/password"): "viewer",
    ("GET", "/users"): "admin",
    ("POST", "/users"): "admin",
    ("PATCH", "/users/{user_id}"): "admin",
    ("GET", "/audit"): "admin",
    ("GET", "/system"): "viewer",
    ("GET", "/checks"): "viewer",
    ("GET", "/techniques"): "viewer",
    ("GET", "/accounts"): "viewer",
    ("GET", "/accounts/scanner-policy"): "viewer",
    ("POST", "/accounts"): "admin",
    ("PUT", "/accounts/{account_id}"): "admin",
    ("DELETE", "/accounts/{account_id}"): "admin",
    ("GET", "/scans"): "viewer",
    ("POST", "/scans"): "analyst",
    ("POST", "/scans/upload"): "analyst",
    ("GET", "/scans/{scan_id}"): "viewer",
    ("DELETE", "/scans/{scan_id}"): "admin",
    ("POST", "/scans/{scan_id}/analyse"): "analyst",
    ("GET", "/scans/{scan_id}/snapshot"): "analyst",
    ("GET", "/scans/{scan_id}/overview"): "viewer",
    ("GET", "/scans/{scan_id}/gaps"): "viewer",
    ("GET", "/scans/{scan_id}/assets"): "viewer",
    ("GET", "/scans/{scan_id}/asset"): "viewer",
    ("GET", "/scans/{scan_id}/findings"): "viewer",
    ("GET", "/scans/{scan_id}/findings/{fingerprint}"): "viewer",
    ("GET", "/scans/{scan_id}/paths"): "viewer",
    ("GET", "/scans/{scan_id}/paths/{key}"): "viewer",
    ("GET", "/scans/{scan_id}/graph"): "viewer",
    ("GET", "/scans/{scan_id}/blocked"): "viewer",
    ("GET", "/scans/{scan_id}/choke-points"): "viewer",
    ("GET", "/scans/{scan_id}/fixes"): "viewer",
    ("POST", "/scans/{scan_id}/what-if"): "viewer",
    ("GET", "/scans/{scan_id}/iam/principals"): "viewer",
    ("GET", "/scans/{scan_id}/iam/check"): "viewer",
    ("GET", "/scans/{scan_id}/iam/who-can"): "viewer",
    ("GET", "/scans/{scan_id}/history"): "viewer",
    ("GET", "/scans/{scan_id}/trend"): "viewer",
    ("GET", "/scans/{scan_id}/report"): "viewer",
    ("POST", "/imports/prowler"): "analyst",
    ("POST", "/imports/custodian"): "analyst",
    ("GET", "/external-findings"): "viewer",
    ("GET", "/overrides"): "viewer",
    ("PUT", "/overrides"): "analyst",
    ("DELETE", "/overrides"): "analyst",
    ("GET", "/remediation"): "viewer",
    ("POST", "/remediation"): "analyst",
    ("GET", "/remediation/{item_id}"): "viewer",
    ("PATCH", "/remediation/{item_id}"): "analyst",
}
LOWER = {"viewer": None, "analyst": "viewer", "admin": "analyst"}


def _walk(routes: object) -> Iterator[tuple[str, str]]:
    for route in routes:  # type: ignore[attr-defined]
        if isinstance(route, APIRoute):
            for method in route.methods - {"HEAD"}:
                yield method, route.path


def api_routes(app: FastAPI) -> set[tuple[str, str]]:
    """From the generated API description, which lists what the application really serves."""
    paths = app.openapi()["paths"]
    return {(method.upper(), path) for path, methods in paths.items() for method in methods}


def concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "1", path)


def test_the_table_lists_exactly_the_routes_of_the_application() -> None:
    app = create_app(make_settings("sqlite://"), start_runner=False)
    routes = api_routes(app)
    expected = {(method, API + path) for method, path in MINIMUM} | set(PUBLIC_ROUTES)
    assert routes == expected
    # Routes hidden from the description would escape this test, so there may be only one.
    hidden = {(m, p) for m, p in _walk(app.routes)} - routes
    assert hidden == {("GET", "/{path:path}")}


@pytest.mark.parametrize(("method", "path"), sorted(MINIMUM))
def test_needs_a_session(demo: Site, method: str, path: str) -> None:
    response = Client(demo.app).request(method, concrete(path))
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


@pytest.mark.parametrize(("method", "path"), sorted(k for k, role in MINIMUM.items() if LOWER[role]))
def test_refuses_the_role_below(demo: Site, method: str, path: str) -> None:
    lower = LOWER[MINIMUM[method, path]]
    assert lower
    response = demo.clients[lower].request(method, concrete(path))
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "forbidden"


# These change the shared session or data; test_same_origin_is_accepted and test_workflows call them.
DESTRUCTIVE = {k for k in MINIMUM if k[0] == "DELETE" or k[1] == "/auth/logout"}


@pytest.mark.parametrize(("method", "path"), sorted(MINIMUM.keys() - DESTRUCTIVE))
def test_accepts_the_lowest_role(demo: Site, method: str, path: str) -> None:
    """With an empty body the request may be invalid, but it is not refused."""
    response = demo.clients[MINIMUM[method, path]].request(method, concrete(path))
    assert response.status_code not in (401, 403, 500), response.text


@pytest.mark.parametrize(("method", "path"), sorted(k for k in MINIMUM if k[0] != "GET"))
@pytest.mark.parametrize("token", ["", "0" * 64], ids=["missing", "wrong"])
def test_state_changes_need_the_csrf_token(demo: Site, method: str, path: str, token: str) -> None:
    response = demo.admin.request(method, concrete(path), headers={"X-CSRF-Token": token})
    assert response.status_code == 403
    assert "CSRF" in response.json()["error"]["message"]


def test_csrf_token_of_another_session_is_refused(demo: Site) -> None:
    other = Client(demo.app, "admin")
    response = demo.admin.request("POST", "/auth/logout", headers={"X-CSRF-Token": other.csrf})
    assert response.status_code == 403


@pytest.mark.parametrize("origin", ["https://evil.example", "http://testserver.evil.example", "null"])
def test_requests_from_other_sites_are_refused(demo: Site, origin: str) -> None:
    response = demo.admin.request("POST", "/auth/logout", headers={"Origin": origin})
    assert response.status_code == 403
    login = Client(demo.app).request(
        "POST", "/auth/login", headers={"Origin": origin}, json={"username": "a", "password": "b"}
    )
    assert login.status_code == 403


def test_same_origin_is_accepted(demo: Site) -> None:
    client = Client(demo.app, "viewer")
    client.send("POST", "/auth/logout", 204, headers={"Origin": "http://testserver"})
    assert client.request("GET", "/auth/session").status_code == 401
