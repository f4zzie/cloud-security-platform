"""What the API says about the demo organisation, compared with the engine's own results."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

import pytest

from analyzers.model import Snapshot
from attack_paths.analysis import analyze
from backend.app.services import reports
from collectors.fixture import parse_upload
from tests.app.conftest import Site

RECORDS = "arn:aws:s3:::meridian-customer-records"


@pytest.fixture(scope="module")
def scan(demo: Site) -> str:
    listing = demo.viewer.get("/scans")
    assert listing["total"] == 2 and listing["latest_id"] == 2
    return f"/scans/{listing['latest_id']}"


def test_overview_numbers_match_the_lists(demo: Site, scan: str) -> None:
    get = demo.viewer.get
    overview = get(f"{scan}/overview")
    summary = overview["scan"]["summary"]
    assert overview["scan"]["synthetic"] is True
    assert summary["assets"] == get(f"{scan}/assets")["total"]
    assert summary["paths"] == get(f"{scan}/paths")["total"]
    assert summary["gaps"] == len(get(f"{scan}/gaps")["items"]) > 0
    for status, count in summary["findings"].items():
        assert get(f"{scan}/findings", status=status)["total"] == count
    for severity, count in summary["failing_by_severity"].items():
        assert get(f"{scan}/findings", status="fail", severity=severity)["total"] == count
    for assurance, count in summary["paths_by_assurance"].items():
        assert get(f"{scan}/paths", assurance=assurance)["total"] == count
    assert [t["scan_id"] for t in overview["trend"]] == [1, 2]
    assert overview["trend"][1]["path_risk"] == summary["total_path_risk"]
    assert overview["previous_scan_id"] == 1


def test_snapshot_survives_the_database(demo: Site, scan: str) -> None:
    """Download, parse and analyse again: same paths as stored."""
    raw = demo.analyst.request("GET", f"{scan}/snapshot").content
    snapshot: Snapshot = parse_upload(raw)
    stored = {p["key"] for p in demo.viewer.get(f"{scan}/paths", limit=200)["items"]}
    assert analyze(snapshot).keys == stored


def test_every_path_has_evidence_and_the_weakest_assurance(demo: Site, scan: str) -> None:
    order = ["VALIDATED", "CONDITIONAL", "THEORETICAL"]
    for item in demo.viewer.get(f"{scan}/paths", limit=200)["items"]:
        path = demo.viewer.get(f"{scan}/paths/{item['key']}")
        edges = [s["edge"] for s in path["steps"]]
        assert all(e["evidence"] and e["evidence"][0]["text"] for e in edges)
        assert order.index(path["assurance"]) == max(order.index(e["assurance"]) for e in edges)
        assert path["steps"][0]["source"]["id"] == path["start_node"]
        assert path["steps"][-1]["target"]["id"] == path["target_node"]
        assert "configuration" in path["disclaimer"]
        assert path["risk_breakdown"]["score"] == path["risk"]


def test_graph_is_the_union_of_its_paths(demo: Site, scan: str) -> None:
    graph = demo.viewer.get(f"{scan}/graph", limit=10)
    nodes, edges = {n["id"] for n in graph["nodes"]}, {e["id"] for e in graph["edges"]}
    assert len(graph["paths"]) == 10 < graph["total_paths"]
    assert {i for p in graph["paths"] for i in p["edges"]} == edges
    assert {e[side] for e in graph["edges"] for side in ("source", "target")} == nodes


def test_filters(demo: Site, scan: str) -> None:
    get = demo.viewer.get
    listing = get(f"{scan}/paths")
    target = listing["targets"][0]["id"]
    assert {p["target_node"] for p in get(f"{scan}/paths", target=target)["items"]} == {target}
    through = get(f"{scan}/paths", asset_id=RECORDS)
    assert through["total"] == get(f"{scan}/asset", asset_id=RECORDS)["path_count"]
    buckets = get(f"{scan}/assets", type="aws.s3.bucket")
    assert {a["type"] for a in buckets["items"]} == {"aws.s3.bucket"}
    assert get(f"{scan}/assets", q="customer-REC")["total"] == 1
    assert get(f"{scan}/assets", q="100%_")["total"] == 0  # wildcards are taken literally
    assert get(f"{scan}/assets", q="'; DROP TABLE users; --")["total"] == 0
    page = get(f"{scan}/assets", limit=5, offset=5)["items"]
    assert [a["asset_id"] for a in page] == [a["asset_id"] for a in get(f"{scan}/assets", limit=10)["items"]][
        5:
    ]


@pytest.mark.parametrize(
    "query", ["limit=0", "limit=201", "offset=-1", "severity=huge", "status=ok", "limit=x"]
)
def test_bad_query_values_are_refused(demo: Site, scan: str, query: str) -> None:
    response = demo.viewer.request("GET", f"{scan}/findings?{query}")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid"


def test_details(demo: Site, scan: str) -> None:
    get = demo.viewer.get
    finding = get(f"{scan}/findings", status="fail")["items"][0]
    detail = get(f"{scan}/findings/{finding['fingerprint']}")
    assert detail["check"]["remediation"] and detail["risk_breakdown"]["factors"]
    asset = get(f"{scan}/asset", asset_id=RECORDS)
    assert asset["config"] and asset["risk_breakdown"]["score"] == asset["risk"]
    assert [v["scan_id"] for v in asset["versions"]] == [1, 2]
    for path in ("findings/none", "paths/none", "asset?asset_id=none"):
        assert demo.viewer.request("GET", f"{scan}/{path}").status_code == 404
    assert demo.viewer.request("GET", "/scans/99/overview").status_code == 404


def test_blocked_steps_name_their_control(demo: Site, scan: str) -> None:
    controls = {b["control"] for b in demo.viewer.get(f"{scan}/blocked")["items"]}
    assert {"scp", "boundary", "nacl", "explicit_deny"} <= controls


def test_choke_point_and_what_if_agree(demo: Site, scan: str) -> None:
    report = demo.viewer.get(f"{scan}/choke-points")
    best = report["ranked"][0]
    result = demo.viewer.send(
        "POST", f"{scan}/what-if", 200, json={"fixes": [f["id"] for f in best["fixes"]]}
    )
    assert result["risk_after"] == best["risk_after"] < result["risk_before"]
    assert sorted(p["key"] for p in result["removed"]) == sorted(best["broken_paths"])
    # Nothing was changed.
    assert demo.viewer.get(f"{scan}/overview")["scan"]["summary"]["total_path_risk"] == result["risk_before"]


def test_what_if_refuses_unknown_fixes(demo: Site, scan: str) -> None:
    demo.viewer.send("POST", f"{scan}/what-if", 404, json={"fixes": ["0" * 16]})
    demo.viewer.send("POST", f"{scan}/what-if", 422, json={"fixes": []})
    demo.viewer.send("POST", f"{scan}/what-if", 422, json={"fixes": ["../../etc"]})


def test_iam_explorer(demo: Site, scan: str) -> None:
    get = demo.viewer.get
    principals = {p["name"]: p["id"] for p in get(f"{scan}/iam/principals")["items"]}
    question = {"action": "s3:GetObject", "resource": RECORDS}
    answer = get(f"{scan}/iam/who-can", **question)
    allowed = {a["principal_name"] for a in answer["items"] if a["decision"]["outcome"] == "allow"}
    assert "release-manager" in allowed and answer["assumptions"]
    assert answer["evaluated"] == answer["not_allowed"] + len(answer["items"])
    one = get(f"{scan}/iam/check", principal=principals["release-manager"], **question)
    assert one["decision"]["outcome"] == "allow" and one["decision"]["statements"]
    bad = demo.viewer.request("GET", f"{scan}/iam/check", params={**question, "principal": "x"})
    assert bad.status_code == 422


def test_history(demo: Site, scan: str) -> None:
    diff = demo.viewer.get(f"{scan}/history")
    old = {p["key"] for p in demo.viewer.get("/scans/1/paths", limit=200)["items"]}
    new = {p["key"] for p in demo.viewer.get(f"{scan}/paths", limit=200)["items"]}
    assert {p["key"] for p in diff["paths"]["closed"]} == old - new != set()
    assert {p["key"] for p in diff["paths"]["new"]} == new - old != set()
    # Each new or closed path names the step that made the difference.
    assert all(any(p["steps"]) for p in [*diff["paths"]["closed"], *diff["paths"]["new"]])
    changed = {a["asset_id"].rsplit("/", 1)[-1]: a["fields"] for a in diff["assets"]["changed"]}
    assert any(f["field"] == "inline_policies" and f["permission"] for f in changed["contractor-raj"])
    demo.viewer.send("GET", "/scans/1/history", 404)


def test_html_report(demo: Site, scan: str) -> None:
    response = demo.viewer.request("GET", f"{scan}/report")
    assert "Escalation techniques that are not evaluated" in response.text
    assert "attachment" in response.headers["Content-Disposition"]
    assert "script" not in response.headers["Content-Security-Policy"]
    assert "Synthetic data" in response.text and "Coverage gaps" in response.text
    assert "<script" not in response.text and "exploited" not in response.text.lower()


def test_html_report_says_that_the_search_stopped(
    demo: Site, scan: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = reports.build

    def cut(db: Any, row: Any) -> dict[str, Any]:
        report = original(db, row)
        search = {"complete": False, "limits_hit": ["arrivals_per_node"], "truncated_pairs": 2}
        summary = {**report["scan"]["summary"], "search": search}
        return {**report, "scan": {**report["scan"], "summary": summary}}

    monkeypatch.setattr(reports, "build", cut)
    text = demo.viewer.request("GET", f"{scan}/report").text
    assert "More paths may exist than are listed" in text and "in more ways than are followed; pairs" in text


def test_json_report(demo: Site, scan: str) -> None:
    report = demo.viewer.request("GET", f"{scan}/report", params={"format": "json"}).json()
    assert report["scan"]["synthetic"] and report["disclaimer"]
    assert len(report["paths"]) == report["scan"]["summary"]["paths"]
    assert report["not_evaluated"] and report["not_evaluated"][0]["permissions"]


@pytest.mark.parametrize("kind", ["paths", "findings", "assets"])
def test_csv_reports(demo: Site, scan: str, kind: str) -> None:
    text = demo.viewer.request("GET", f"{scan}/report", params={"format": "csv", "kind": kind}).text
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == demo.viewer.get(f"{scan}/{kind}")["total"]
    assert {r["data"] for r in rows} == {"synthetic"}


def test_catalogues(demo: Site) -> None:
    system = demo.viewer.get("/system")
    assert [s["name"] for s in system["demo_snapshots"]] == ["meridian-week-1", "meridian-week-2"]
    checks = demo.viewer.get("/checks")["items"]
    assert len([c for c in checks if c["id"].startswith("aws")]) >= 35 or len(checks) >= 35
    assert len(demo.viewer.get("/techniques")["items"]) >= 15
    assert demo.viewer.get("/techniques")["not_covered"][0].keys() == {"permissions", "reason"}
    policy: dict[str, Any] = demo.viewer.get("/accounts/scanner-policy")
    actions = json.dumps(policy)
    assert "Get" in actions and "Create" not in actions and "Delete" not in actions
