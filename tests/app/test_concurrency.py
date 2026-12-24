"""What other requests see while one request, or the analysis in the background, is at work."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select
from sqlalchemy.engine import make_url

from backend.app import models as m
from backend.app.services import cache, remediation, reports, scans
from tests.app.conftest import Client, Site

WEEKS = [Path(f"collectors/fixtures/meridian-week-{n}.json").read_bytes() for n in (1, 2)]


def upload(site: Site, raw: bytes) -> int:
    answer = site.analyst.send("POST", "/scans/upload", 202, files={"file": ("s.json", raw)})
    return int(answer["id"])


def analysed(site: Site, raw: bytes = WEEKS[1]) -> int:
    scan = upload(site, raw)
    site.work()
    return scan


def drop(site: Site, scan: int) -> None:
    """Another process deletes the scan."""
    with site.app.state.factory() as db:
        db.execute(delete(m.Scan).where(m.Scan.id == scan))
        db.commit()


def can_write(site: Site) -> bool:
    """SQLite has one writer at a time; ask for that place without waiting."""
    path = make_url(site.app.state.settings.database_url).database or ""
    with closing(sqlite3.connect(path, timeout=0)) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError:
            return False
        connection.rollback()
        return True


def test_changes_are_stored_before_they_are_acknowledged(fresh: Site) -> None:
    scan = analysed(fresh)
    path = fresh.viewer.get(f"/scans/{scan}/paths")["items"][0]["key"]
    asset = fresh.viewer.get(f"/scans/{scan}/assets")["items"][0]["asset_id"]
    seen: dict[str, tuple[int, int]] = {}
    factory, pool = fresh.app.state.factory, fresh.app.state.engine.pool
    expected: Any = None

    async def watched(scope: Any, receive: Any, send: Any) -> None:
        async def observe(message: Any) -> None:
            if message["type"] == "http.response.start" and expected is not None:
                name, query = expected
                held = pool.checkedout()
                with factory() as db:
                    seen[name] = (db.scalar(query), held)
            await send(message)

        await fresh.app(scope, receive, observe)

    client = Client(fresh.app)
    client.http = TestClient(watched)
    assert client.login("admin").status_code == 200

    def count(model: Any, *where: Any) -> Any:
        return select(func.count()).select_from(model).where(*where)

    steps: list[tuple[str, str, int, Any, Any]] = [
        ("POST", "/users", 201, {"username": "newcomer", "password": "a-long-enough-one", "role": "viewer"},
         count(m.User, m.User.username == "newcomer")),
        ("POST", "/remediation", 201, {"scan_id": scan, "kind": "path", "key": path}, count(m.RemediationItem)),
        ("PUT", "/overrides", 200, {"asset_id": asset, "sensitivity": "low"}, count(m.AssetOverride)),
        ("POST", "/scans", 202, {"kind": "demo", "snapshot": "meridian-week-1"}, count(m.Scan, m.Scan.source == "fixture")),
    ]  # fmt: skip
    for method, url, status, body, query in steps:
        expected = (url, query)
        client.send(method, url, status, json=body)
    assert seen == {url: (1, 0) for _, url, _, _, _ in steps}  # one row, and no connection still in use
    expected = ("logout", count(m.UserSession, m.UserSession.user_id == select(m.User.id).where(m.User.username == "admin").scalar_subquery()))  # fmt: skip
    with fresh.app.state.factory() as db:
        sessions = db.scalar(expected[1])
    client.send("POST", "/auth/logout", 204)
    assert seen["logout"] == (sessions - 1, 0)


@pytest.mark.parametrize("step", ["assess", "rank"])
def test_no_transaction_is_open_while_the_analysis_computes(
    fresh: Site, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    upload(fresh, WEEKS[1])
    held: list[int] = []

    def watch(original: Callable[..., Any]) -> Callable[..., Any]:
        def run(*args: Any, **kwargs: Any) -> Any:
            held.append(fresh.app.state.engine.pool.checkedout())
            return original(*args, **kwargs)

        return run

    if step == "assess":
        monkeypatch.setattr(scans, "assess", watch(scans.assess))
    else:
        monkeypatch.setattr(scans.ChokePointFinder, "report", watch(scans.ChokePointFinder.report))
    fresh.work()
    assert held == [0]


def test_a_report_does_not_lock_the_database(
    backend: Any, fresh: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    if backend.kind != "sqlite":
        pytest.skip("PostgreSQL has no single writer")
    scan, free = analysed(fresh), []
    original = reports.build

    def build(*args: Any) -> Any:
        result = original(*args)
        free.append(can_write(fresh))
        return result

    monkeypatch.setattr(reports, "build", build)
    fresh.viewer.send("GET", f"/scans/{scan}/report?format=json", 200)
    assert free == [True]
    actions = [e["action"] for e in fresh.admin.get("/audit")["items"]]
    assert actions[0] == "report.download"


@pytest.mark.parametrize("question", ["what-if", "explorer", "report"])
def test_a_scan_deleted_during_a_request_is_not_found(
    fresh: Site, monkeypatch: pytest.MonkeyPatch, question: str
) -> None:
    scan = analysed(fresh)
    fix = fresh.viewer.get(f"/scans/{scan}/fixes")["items"][0]["id"]

    def deleting(original: Callable[..., Any]) -> Callable[..., Any]:
        def run(*args: Any) -> Any:
            drop(fresh, scan)
            return original(*args)

        return run

    monkeypatch.setattr(cache, "load_snapshot", deleting(cache.load_snapshot))
    monkeypatch.setattr(reports, "build", deleting(reports.build))
    if question == "what-if":
        response = fresh.viewer.request("POST", f"/scans/{scan}/what-if", json={"fixes": [fix]})
    elif question == "explorer":
        asked = {"action": "s3:GetObject", "resource": "arn:aws:s3:::meridian-customer-records"}
        response = fresh.viewer.request("GET", f"/scans/{scan}/iam/who-can", params=asked)
    else:
        response = fresh.viewer.request("GET", f"/scans/{scan}/report", params={"format": "html"})
    assert response.status_code == 404, response.text
    assert "deleted" in response.json()["error"]["message"]


def test_a_scan_deleted_during_its_analysis_ends_quietly(
    fresh: Site, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan, original = upload(fresh, WEEKS[1]), scans.assess

    def assess(*args: Any) -> Any:
        drop(fresh, scan)
        return original(*args)

    monkeypatch.setattr(scans, "assess", assess)
    fresh.work()
    assert fresh.viewer.get("/scans")["total"] == 0
    monkeypatch.undo()
    assert analysed(fresh) and fresh.viewer.get("/scans")["items"][0]["analysis_status"] == "ready"


def test_the_number_of_a_deleted_scan_carries_no_old_answers(fresh: Site) -> None:
    """SQLite gives the highest number away again after a deletion."""
    asked = {"action": "iam:CreateUser", "resource": "*"}
    second = analysed(fresh, WEEKS[1])
    of_second = fresh.viewer.get(f"/scans/{second}/iam/who-can", **asked)
    fresh.admin.send("DELETE", f"/scans/{second}", 204)
    first = analysed(fresh, WEEKS[0])
    of_first = fresh.viewer.get(f"/scans/{first}/iam/who-can", **asked)
    assert of_first["evaluated"] != of_second["evaluated"]


def test_a_new_scan_with_a_reused_number_still_checks_claimed_fixes(fresh: Site) -> None:
    scan = analysed(fresh, WEEKS[1])
    key = fresh.viewer.get(f"/scans/{scan}/paths")["items"][0]["key"]
    item = fresh.analyst.send("POST", "/remediation", 201, json={"scan_id": scan, "kind": "path", "key": key})
    fresh.analyst.send("PATCH", f"/remediation/{item['id']}", 200, json={"status": "fixed"})
    fresh.admin.send("DELETE", f"/scans/{scan}", 204)
    analysed(fresh, WEEKS[1])
    state = fresh.viewer.get(f"/remediation/{item['id']}")
    assert state["status"] == "open" and "still present" in state["events"][-1]["note"]


def test_tracking_the_same_path_twice_at_once(fresh: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    scan = analysed(fresh)
    key = fresh.viewer.get(f"/scans/{scan}/paths")["items"][0]["key"]
    body = {"scan_id": scan, "kind": "path", "key": key}
    original, inside = remediation.latest_scan, []

    def meanwhile(*args: Any) -> Any:
        if not inside:
            inside.append(1)
            fresh.admin.send("POST", "/remediation", 201, json=body)
        return original(*args)

    monkeypatch.setattr(remediation, "latest_scan", meanwhile)
    fresh.analyst.send("POST", "/remediation", 409, json=body)
    assert fresh.viewer.get("/remediation")["total"] == 1
