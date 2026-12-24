"""Scans, uploads, imports, overrides and remediation from request to result."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, update

from backend.app import models as m
from backend.app.services import scans as scan_service
from backend.app.services import store
from collectors import fixture, importers
from collectors.base import CollectorError
from tests.app.conftest import Client, Site

FIXTURES = Path(fixture.__file__).parent / "fixtures"
SAMPLES = Path(importers.__file__).parent / "samples"
WEEKS = [(FIXTURES / f"meridian-week-{n}.json").read_bytes() for n in (1, 2)]
PROWLER = (SAMPLES / "prowler-meridian.ocsf.json").read_bytes()
RECORDS = "arn:aws:s3:::meridian-customer-records"
RAJ = "arn:aws:iam::222222222222:user/contractor-raj"


def upload(site: Site, raw: bytes, status: int = 202, label: str = "upload") -> Any:
    files = {"file": ("snapshot.json", raw, "application/json")}
    return site.analyst.send("POST", "/scans/upload", status, files=files, data={"label": label})


def rows(site: Site, model: Any) -> int:
    with site.app.state.factory() as db:
        return int(db.scalar(select(func.count()).select_from(model)) or 0)


def test_demo_scan(fresh: Site) -> None:
    scan = fresh.analyst.send("POST", "/scans", 202, json={"kind": "demo", "snapshot": "meridian-week-1"})
    assert scan["status"] == "queued"
    waiting = fresh.viewer.request("GET", f"/scans/{scan['id']}/overview")
    assert waiting.status_code == 409 and waiting.json()["error"]["details"]["status"] == "queued"
    fresh.work()
    done = fresh.viewer.get(f"/scans/{scan['id']}")
    assert (done["status"], done["analysis_status"], done["analysis_version"]) == ("completed", "ready", 1)
    fresh.analyst.send("POST", "/scans", 422, json={"kind": "demo", "snapshot": "../../etc/passwd"})


def test_background_thread_does_the_work(build: Callable[..., FastAPI]) -> None:
    app = build(start_runner=True, choke_points_verified=1)
    client = Client(app, "analyst")
    scan = client.send("POST", "/scans", 202, json={"kind": "demo", "snapshot": "meridian-week-2"})
    deadline = time.monotonic() + 60
    while client.get(f"/scans/{scan['id']}")["analysis_status"] != "ready":
        assert time.monotonic() < deadline
        time.sleep(0.2)
    assert client.get(f"/scans/{scan['id']}/overview")["scan"]["summary"]["paths"] > 0


def test_restart_marks_unfinished_scans(fresh: Site) -> None:
    scan = fresh.analyst.send("POST", "/scans", 202, json={"kind": "demo", "snapshot": "meridian-week-1"})
    with fresh.app.state.factory() as db:
        db.execute(update(m.Scan).values(status="running"))
        db.commit()
    fresh.app.state.runner.recover()
    state = fresh.viewer.get(f"/scans/{scan['id']}")
    assert state["status"] == "interrupted" and "Start it again" in state["error"]


def test_versions_are_shared_and_deleted_with_the_last_scan(fresh: Site) -> None:
    first = upload(fresh, WEEKS[0])["id"]
    count = rows(fresh, m.AssetVersion)
    second = upload(fresh, WEEKS[1])["id"]
    contents = {json.dumps(a, sort_keys=True) for raw in WEEKS for a in json.loads(raw)["assets"]}
    assert count < rows(fresh, m.AssetVersion) == len(contents) < 2 * count
    fresh.work()
    fresh.admin.send("DELETE", f"/scans/{first}", 204)
    assert rows(fresh, m.AssetVersion) == len(json.loads(WEEKS[1])["assets"])
    fresh.admin.send("DELETE", f"/scans/{second}", 204)
    for model in (m.AssetVersion, m.AssetRow, m.FindingRow, m.GraphNodeRow, m.GraphEdgeRow, m.AttackPathRow, m.PathStepRow,
                  m.RiskScoreRow, m.CoverageGapRow, m.BlockedStepRow, m.ScanAsset):  # fmt: skip
        assert rows(fresh, model) == 0, model.__tablename__


def test_failed_collection_is_visible(fresh: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    account = {"provider": "aws", "reference": "123456789012", "name": "prod", "profile": "audit"}
    key = fresh.admin.send("POST", "/accounts", 201, json=account)["id"]

    class Broken:
        def collect(self, progress: Callable[[str], None]) -> None:
            progress("starting")
            raise CollectorError("prod: the credentials were refused (AccessDenied)")

    monkeypatch.setattr(scan_service, "build_collector", lambda db, scan: Broken())
    scan = fresh.analyst.send("POST", "/scans", 202, json={"kind": "live", "accounts": [key]})
    fresh.analyst.send("POST", "/scans", 409, json={"kind": "live", "accounts": [key]})
    fresh.work()
    state = fresh.viewer.get(f"/scans/{scan['id']}")
    assert state["status"] == "failed" and "AccessDenied" in state["error"]


def test_unexpected_errors_stay_in_the_log(
    fresh: Site, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def explode(*_: Any) -> None:
        raise ZeroDivisionError("secret internals")

    monkeypatch.setattr(scan_service, "assess", explode)
    scan = upload(fresh, WEEKS[0])["id"]
    fresh.work()
    state = fresh.viewer.get(f"/scans/{scan}")
    assert state["analysis_status"] == "failed" and "secret internals" not in state["error"]
    assert "secret internals" in caplog.text
    monkeypatch.undo()
    fresh.analyst.send("POST", f"/scans/{scan}/analyse", 202)
    fresh.work()
    state = fresh.viewer.get(f"/scans/{scan}")
    assert state["analysis_status"] == "ready" and state["error"] == ""


def test_live_scans_can_be_turned_off(build: Callable[..., FastAPI]) -> None:
    client = Client(build(live_scans=False), "analyst")
    client.send("POST", "/scans", 403, json={"kind": "live", "accounts": [1]})


def test_cloud_accounts(fresh: Site) -> None:
    good = {
        "provider": "aws", "reference": "123456789012", "name": "prod", "external_id": "shared-value-1",
        "role_arn": "arn:aws:iam::123456789012:role/security/cspm", "regions": ["eu-west-1"],
    }  # fmt: skip
    created = fresh.admin.send("POST", "/accounts", 201, json=good)
    assert created["has_external_id"] is True and "shared-value-1" not in json.dumps(created)
    fresh.admin.send("POST", "/accounts", 409, json=good)
    for change in (
        {"reference": "12345"},
        {"role_arn": "arn:aws:iam::999999999999:role/x"},
        {"regions": ["eu-west-1; rm"]},
        {"profile": "$(id)"},
        {"provider": "azure"},
        {"role_arn": None},
        {"access_key": "AKIA"},
    ):
        fresh.admin.send("POST", "/accounts", 422, json={**good, **change})
    path = f"/accounts/{created['id']}"
    keep = {k: good[k] for k in ("role_arn", "regions")}
    changed = fresh.admin.send("PUT", path, 200, json={**keep, "name": "production"})
    assert changed["name"] == "production" and changed["has_external_id"]
    assert not fresh.admin.send("PUT", path, 200, json={"name": "production"})["has_external_id"]
    fresh.admin.send("PUT", path, 422, json={"name": "x", "role_arn": "arn:aws:iam::999999999999:role/x"})
    fresh.admin.send("DELETE", path, 204)
    assert fresh.viewer.get("/accounts")["items"] == []


def test_imports_change_the_newest_scan_only(fresh: Site) -> None:
    old, new = upload(fresh, WEEKS[0])["id"], upload(fresh, WEEKS[1])["id"]
    fresh.work()
    before = {i: fresh.viewer.get(f"/scans/{i}") for i in (old, new)}
    result = fresh.analyst.send("POST", "/imports/prowler", 202, files={"file": ("x.json", PROWLER)})
    assert result["source"] == "prowler" and result["scans_to_reanalyse"] == 1
    folder = SAMPLES / "custodian" / "ec2-missing-owner-tag"
    files = {n: (f"{n}.json", (folder / f"{n}.json").read_bytes()) for n in ("metadata", "resources")}
    fresh.analyst.send("POST", "/imports/custodian", 202, files=files)
    fresh.work()
    after = {i: fresh.viewer.get(f"/scans/{i}") for i in (old, new)}
    assert after[old] == before[old]
    assert after[new]["analysis_version"] == before[new]["analysis_version"] + 1
    assert after[new]["summary"]["total_path_risk"] != before[new]["summary"]["total_path_risk"]
    listing = fresh.viewer.get("/external-findings", scan_id=new)
    assert listing["relations"].keys() >= {"confirms", "new"} and all(
        i["synthetic"] for i in listing["items"]
    )
    total = fresh.viewer.get("/external-findings")["total"]
    fresh.analyst.send("POST", "/imports/prowler", 202, files={"file": ("x.json", PROWLER)})
    assert fresh.viewer.get("/external-findings")["total"] == total  # replaced, not doubled


def test_overrides_reanalyse(fresh: Site) -> None:
    scan = upload(fresh, WEEKS[1])["id"]
    fresh.work()
    assert fresh.viewer.get(f"/scans/{scan}/paths", target=RECORDS)["total"] > 0
    body = {"asset_id": RECORDS, "sensitivity": "low", "note": "test data only"}
    fresh.analyst.send("PUT", "/overrides", 200, json=body)
    assert fresh.viewer.get(f"/scans/{scan}")["analysis_status"] == "pending"
    fresh.work()
    assert fresh.viewer.get(f"/scans/{scan}/paths", target=RECORDS)["total"] == 0
    asset = fresh.viewer.get(f"/scans/{scan}/asset", asset_id=RECORDS)
    assert asset["sensitivity"] == "low" and asset["override"]["updated_by"] == "analyst"
    # What-if works with the same override as the stored results.
    fix = fresh.viewer.get(f"/scans/{scan}/fixes")["items"][0]["id"]
    result = fresh.viewer.send("POST", f"/scans/{scan}/what-if", 200, json={"fixes": [fix]})
    assert result["risk_before"] == fresh.viewer.get(f"/scans/{scan}")["summary"]["total_path_risk"]
    fresh.analyst.send("DELETE", f"/overrides?asset_id={RECORDS}", 204)
    fresh.analyst.send("DELETE", f"/overrides?asset_id={RECORDS}", 404)
    fresh.work()
    assert fresh.viewer.get(f"/scans/{scan}/paths", target=RECORDS)["total"] > 0
    fresh.analyst.send("PUT", "/overrides", 404, json={**body, "asset_id": "arn:aws:s3:::unknown"})
    fresh.analyst.send("PUT", "/overrides", 422, json={"asset_id": RECORDS})


# -- remediation --------------------------------------------------------------------


def track(site: Site, scan: int, kind: str, key: str) -> Any:
    return site.analyst.send("POST", "/remediation", 201, json={"scan_id": scan, "kind": kind, "key": key})


def change(site: Site, item: Any, expected: int = 200, /, **body: Any) -> Any:
    return site.analyst.send("PATCH", f"/remediation/{item['id']}", expected, json=body)


def test_fixes_are_confirmed_or_reopened_by_the_next_scan(fresh: Site) -> None:
    first = upload(fresh, WEEKS[0])["id"]
    fresh.work()
    paths = {p["title"]: p["key"] for p in fresh.viewer.get(f"/scans/{first}/paths", limit=200)["items"]}
    closed = track(fresh, first, "path", paths["Internet (anyone) to meridian-legacy-exports"])
    findings = fresh.viewer.get(f"/scans/{first}/findings", status="fail", limit=200)["items"]
    by_check = {(f["check_id"], f["asset_id"].rsplit("/", 1)[-1]): f for f in findings}
    open_ssh, remains = by_check["ec2-sg-admin-ports", "sg-bastion"], by_check["iam-user-mfa", "helpdesk-tom"]
    fixed, still = (track(fresh, first, "finding", f["fingerprint"]) for f in (open_ssh, remains))
    claimed = change(fresh, still, status="fixed")
    assert claimed["awaiting_confirmation"] is True
    fresh.analyst.send(
        "POST", "/remediation", 409, json={"scan_id": first, "kind": "path", "key": closed["key"]}
    )

    # Analysing the same scan again proves nothing.
    fresh.analyst.send("POST", f"/scans/{first}/analyse", 202)
    fresh.work()
    assert fresh.viewer.get(f"/remediation/{still['id']}")["awaiting_confirmation"] is True

    second = upload(fresh, WEEKS[1])["id"]
    fresh.work()
    get = fresh.viewer.get
    for item in (closed, fixed):
        state = get(f"/remediation/{item['id']}")
        assert (state["status"], state["confirmed_scan_id"]) == ("fixed", second), state["events"]
    state = get(f"/remediation/{still['id']}")
    assert state["status"] == "open" and "still present" in state["events"][-1]["note"]
    assert state["events"][-1]["actor"] == "system"


def test_a_new_coverage_gap_does_not_confirm_a_fix(fresh: Site) -> None:
    first = upload(fresh, WEEKS[0])["id"]
    fresh.work()
    paths = {p["title"]: p["key"] for p in fresh.viewer.get(f"/scans/{first}/paths", limit=200)["items"]}
    item = track(fresh, first, "path", paths["Internet (anyone) to meridian-legacy-exports"])
    later = json.loads(WEEKS[1])
    gap = dict(later["gaps"][0])
    later["gaps"].append({**gap, "operation": "ListBuckets", "account_id": "222222222222"})
    upload(fresh, json.dumps(later).encode())
    fresh.work()
    state = fresh.viewer.get(f"/remediation/{item['id']}")
    assert state["status"] == "open" and "could not tell" in state["events"][-1]["note"]


def test_accepted_risk_needs_an_expiry_and_a_reason(fresh: Site) -> None:
    scan = upload(fresh, WEEKS[1])["id"]
    fresh.work()
    key = fresh.viewer.get(f"/scans/{scan}/paths")["items"][0]["key"]
    item = track(fresh, scan, "path", key)
    soon = (m.utcnow() + timedelta(days=30)).isoformat()
    change(fresh, item, 422, status="accepted_risk", note="ok")
    change(fresh, item, 422, status="accepted_risk", accepted_until=soon)
    for bad in (m.utcnow() - timedelta(days=1), m.utcnow() + timedelta(days=800)):
        change(fresh, item, 422, status="accepted_risk", accepted_until=bad.isoformat(), note="ok")
    accepted = change(fresh, item, status="accepted_risk", accepted_until=soon, note="agreed with the owner")
    assert accepted["status"] == "accepted_risk" and not accepted["acceptance_expired"]
    with fresh.app.state.factory() as db:
        db.execute(update(m.RemediationItem).values(accepted_until=m.utcnow() - timedelta(seconds=1)))
        db.commit()
    assert fresh.viewer.get("/remediation")["items"][0]["acceptance_expired"]
    fresh.app.state.runner._cleaned = 0.0
    fresh.work()
    state = fresh.viewer.get(f"/remediation/{item['id']}")
    assert state["status"] == "open" and "expired" in state["events"][-1]["note"]
    assert change(fresh, item, assignee="dana")["assignee"] == "dana"


# -- uploads that must be refused ---------------------------------------------------


def nested(depth: int) -> bytes:
    return b"[" * depth + b"]" * depth


def altered(**changes: Any) -> bytes:
    return json.dumps({**json.loads(WEEKS[0]), **changes}).encode()


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not json",
        b"\xff\xfe\x00",
        b"[]",
        b"{}",
        b'{"a": NaN}',
        nested(200),
        nested(100_000),
        altered(provider="other"),
        altered(assets=[{"id": "x"}]),
        altered(unexpected=1),
    ],
    ids=lambda raw: raw[:12].decode("latin-1") + str(len(raw)),
)
def test_malformed_uploads(fresh: Site, raw: bytes) -> None:
    error = upload(fresh, raw, 422)["error"]
    assert "Traceback" not in error["message"] and len(error["message"]) < 600
    for name in ("prowler",):
        fresh.analyst.send("POST", f"/imports/{name}", 422, files={"file": ("x", raw)})
    fresh.analyst.send(
        "POST", "/imports/custodian", 422, files={"metadata": ("m", raw), "resources": ("r", raw)}
    )
    assert rows(fresh, m.Scan) == 0


def test_oversized_uploads(fresh: Site) -> None:
    padded = WEEKS[0] + b" " * (2 * 1024 * 1024)
    assert upload(fresh, padded, 413)["error"]["code"] == "too_large"
    assert upload(fresh, padded + b" " * (4 * 1024 * 1024), 413)["error"]["code"] == "too_large"
    huge = {"username": "x" * (1024 * 1024 + 10), "password": "x"}
    assert Client(fresh.app).request("POST", "/auth/login", json=huge).status_code == 413


def test_hostile_names_stay_text_in_reports(fresh: Site) -> None:
    data = json.loads(WEEKS[0])
    for asset in data["assets"]:
        if asset["id"] == RECORDS:
            asset["name"] = "=HYPERLINK(1)<script>alert(1)</script>"
    scan = upload(fresh, json.dumps(data).encode(), label="<img src=x onerror=alert(1)>")["id"]
    fresh.work()
    html = fresh.viewer.request("GET", f"/scans/{scan}/report").text
    assert "<script>alert" not in html and "<img" not in html
    assert "&lt;script&gt;alert(1)" in html
    text = fresh.viewer.request(
        "GET", f"/scans/{scan}/report", params={"format": "csv", "kind": "assets"}
    ).text
    assert "'=HYPERLINK" in text and ",=HYPERLINK" not in text


def test_requests_during_an_analysis_are_not_lost(fresh: Site, monkeypatch: pytest.MonkeyPatch) -> None:
    """A change that arrives while the analysis runs leads to another analysis."""
    scan = upload(fresh, WEEKS[1])["id"]
    original, asked = store.save_assessment, threading.Event()

    def interrupted(db: Any, row: m.Scan, result: Any) -> None:
        if not asked.is_set():
            asked.set()
            db.execute(update(m.Scan).where(m.Scan.id == scan).values(analysis_status="pending"))
        original(db, row, result)

    monkeypatch.setattr(store, "save_assessment", interrupted)
    fresh.work()
    state = fresh.viewer.get(f"/scans/{scan}")
    assert (state["analysis_version"], state["analysis_status"]) == (2, "ready")
