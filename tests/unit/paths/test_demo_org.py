"""Acceptance tests on the shipped demo organisation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from analyzers.model import Snapshot
from attack_paths.analysis import Analysis, analyze
from attack_paths.chokepoints import ChokePointFinder
from attack_paths.graph import Assurance, EdgeType
from attack_paths.whatif import apply_fixes, simulate
from scripts.build_fixtures import FIXTURES, OUTPUT, render

P, D = "222222222222", "333333333333"


def load(name: str) -> Snapshot:
    return Snapshot.model_validate_json((OUTPUT / f"{name}.json").read_text())


@pytest.fixture(scope="module")
def week_1() -> Analysis:
    return analyze(load("meridian-week-1"))


def labels(analysis: Analysis) -> set[tuple[str, str]]:
    return {
        (analysis.graph.nodes[p.path.start].label, analysis.graph.nodes[p.path.target].label)
        for p in analysis.paths
    }


@pytest.mark.parametrize("name", FIXTURES)
def test_shipped_files_match_their_source(name: str) -> None:
    assert (OUTPUT / f"{name}.json").read_text() == render(FIXTURES[name]())


def test_scenario_size() -> None:
    snapshot = load("meridian-week-1")
    assert len(snapshot.accounts) >= 2 and len(snapshot.assets) >= 60
    assert snapshot.synthetic


def test_expected_multi_step_paths(week_1: Analysis) -> None:
    expected = {
        ("Internet (anyone)", "meridian-customer-records"),  # OIDC trust without a subject, across accounts
        ("Internet (anyone)", "Administrator of meridian-production"),  # SSH, IMDSv1, PassRole
        ("Internet (anyone)", "orders-db-master"),  # through the load balancer
        ("External account 444444444444", "meridian-partner-exports"),
        ("dev-anna", "meridian-customer-records"),  # CreatePolicyVersion, then across accounts
        ("contractor-raj", "meridian-finance-reports"),  # UpdateFunctionCode
        ("helpdesk-tom", "orders-db-master"),  # SendCommand
        ("External account 555555555555", "meridian-finance-reports"),
    }
    assert expected <= labels(week_1)
    multi = [p for p in week_1.paths if len(p.path.steps) >= 2]
    assert len({p.path.key for p in multi}) >= 6


def test_near_misses_are_not_paths_but_are_explained(week_1: Analysis) -> None:
    found = labels(week_1)
    starts = {s for s, _ in found}
    assert "support-olga" not in starts  # SCP denies AttachUserPolicy
    assert "dev-ben" not in starts  # permissions boundary
    assert "analyst-mia" not in starts  # explicit deny on one bucket, KMS key policy on the other
    assert ("Internet (anyone)", "meridian-invoices") not in found  # Block Public Access
    direct_ssh = [
        p
        for p in week_1.paths
        if len(p.path.steps) > 1
        and p.path.nodes[:2] == ("internet", f"arn:aws:ec2:us-east-1:{P}:instance/i-batch-1#network")
    ]
    assert not direct_ssh  # network ACL
    blocked = {
        (b.control, b.source.rsplit("/", 1)[-1], b.target.rsplit("/", 1)[-1].rsplit(":", 1)[-1])
        for b in week_1.graph.blocked
    }
    assert ("scp", "support-olga", P) in blocked
    assert ("boundary", "dev-ben", D) in blocked
    assert ("explicit_deny", "reporting", "meridian-customer-records") in blocked
    assert ("kms", "reporting", "meridian-payroll") in blocked
    assert ("nacl", "internet", "i-batch-1#network") in blocked
    assert ("imds", "i-lab-1", "lab") in blocked
    assert ("public_access_block", "internet", "meridian-invoices") in blocked


@pytest.mark.parametrize(
    ("asset", "field", "value", "start", "target"),
    [
        # Remove each guardrail in turn: the near miss must become a path.
        (
            f"arn:aws:iam::{D}:user/dev-ben",
            "boundary",
            None,
            "dev-ben",
            "Administrator of meridian-development",
        ),
        (
            "arn:aws:s3:::meridian-customer-records",
            "policy",
            None,
            "analyst-mia",
            "meridian-customer-records",
        ),
        ("arn:aws:s3:::meridian-payroll", "encryption", None, "analyst-mia", "meridian-payroll"),
    ],
)
def test_removing_a_guardrail_opens_the_path(
    asset: str, field: str, value: object, start: str, target: str
) -> None:
    snapshot = load("meridian-week-1")
    next(a for a in snapshot.assets if a.id == asset).config[field] = value
    assert (start, target) in labels(analyze(snapshot))


def test_removing_the_scp_opens_the_path() -> None:
    snapshot = load("meridian-week-1")
    account = next(a for a in snapshot.accounts if a.id == P)
    for level in account.scp_levels or []:
        level.policies = [p for p in level.policies if p.name == "FullAWSAccess"]
    assert ("support-olga", "Administrator of meridian-production") in labels(analyze(snapshot))


def test_removing_the_network_acl_opens_the_way_in(week_1: Analysis) -> None:
    instance = f"arn:aws:ec2:us-east-1:{P}:instance/i-batch-1"

    def reached(analysis: Analysis) -> bool:
        return any(
            (e.source, e.target) == ("internet", f"{instance}#network") for e in analysis.graph.edges.values()
        )

    assert not reached(week_1)
    snapshot = load("meridian-week-1")
    nacl = next(a for a in snapshot.assets if a.name == "acl-batch")
    for entry in nacl.config["entries"]:
        entry["cidr"] = "0.0.0.0/0"
    assert reached(analyze(snapshot))


def test_every_path_is_supported(week_1: Analysis) -> None:
    for scored in week_1.paths:
        steps = scored.path.steps
        assert scored.path.assurance == min(s.edge.assurance for s in steps)
        assert all(s.edge.evidence for s in steps)
        assert [s.edge.source for s in steps[1:]] == [s.edge.target for s in steps[:-1]]
        if scored.path.assurance is Assurance.CONDITIONAL:
            assert any(s.edge.conditions for s in steps)
        if scored.path.assurance is Assurance.THEORETICAL:
            assert any(
                s.edge.type in (EdgeType.POTENTIAL_EXECUTION, EdgeType.CAN_READ) and s.edge.prerequisites
                for s in steps
            )
        assert 0 <= scored.risk.score <= 100


def test_wording_never_claims_exploitation(week_1: Analysis) -> None:
    text = json.dumps([p.to_dict(week_1.graph) for p in week_1.paths]).lower()
    assert "exploit" not in text


def test_reach_alone_never_counts_as_compromise(week_1: Analysis) -> None:
    """Any path that goes from an exposed service into a workload is THEORETICAL."""
    for scored in week_1.paths:
        if any(s.edge.type is EdgeType.NETWORK_REACH for s in scored.path.steps):
            assert scored.path.assurance is Assurance.THEORETICAL


def test_top_choke_point_is_verified_by_recomputation(week_1: Analysis) -> None:
    report = ChokePointFinder().report(week_1, verify=5, plan_steps=2)
    top = report.ranked[0]
    assert top.risk_removed > 0 and top.broken_paths
    after = analyze(apply_fixes(week_1.snapshot, top.fixes))
    assert set(top.broken_paths) == week_1.keys - after.keys
    assert top.risk_after == after.total_risk
    assert [c.risk_removed for c in report.ranked] == sorted(
        (c.risk_removed for c in report.ranked), reverse=True
    )
    assert report.plan[0].risk_after == report.plan[1].risk_before


def test_what_if_leaves_the_snapshot_alone(week_1: Analysis) -> None:
    before = week_1.snapshot.model_dump_json()
    fix = next(f for p in week_1.paths for s in p.path.steps for f in s.edge.fixes)
    result = simulate(week_1, [fix])
    assert week_1.snapshot.model_dump_json() == before
    assert {p.path.key for p in result.removed} | {p.path.key for p in result.remaining} == week_1.keys


def test_no_single_fix_beats_the_ranking(week_1: Analysis) -> None:
    """Try every fix by itself; the ranking may not miss a better one."""
    fixes = {
        f.id: f
        for p in week_1.paths
        for s in p.path.steps
        for e in (s.edge, *s.alternatives)
        for f in e.fixes
    }
    assert len(fixes) > 20
    removed = {}
    for fix in fixes.values():
        assert fix.title and fix.impact and fix.cli and fix.terraform
        result = simulate(week_1, [fix])
        removed[fix.id] = result.risk_removed
        for edge in week_1.graph.edges.values():
            alone = edge.type is not EdgeType.NETWORK_REACH or len(edge.fixes) == 1
            if alone and fix.id in {f.id for f in edge.fixes}:
                left = result.after.graph.edges.get(edge.id)
                assert left is None or left.assurance < edge.assurance, f"{fix.title}: {edge.summary}"
        assert removed[fix.id] >= 0, fix.title  # a fix never adds risk
    ranked = ChokePointFinder().report(week_1, plan_steps=1).ranked
    assert ranked[0].risk_removed >= max(removed.values())
    for point in ranked:
        if len(point.fixes) == 1:
            assert point.risk_removed == removed[point.fixes[0].id]


def test_second_week_changes(week_1: Analysis) -> None:
    later = analyze(load("meridian-week-2"))
    assert ("Internet (anyone)", "meridian-legacy-exports") in labels(week_1) - labels(later)
    assert ("Internet (anyone)", "Administrator of meridian-production") not in labels(later)
    assert ("contractor-raj", "Administrator of meridian-production") in labels(later) - labels(week_1)


def test_result_is_deterministic(week_1: Analysis) -> None:
    again = analyze(load("meridian-week-1"))
    assert [p.path.key for p in again.paths] == [p.path.key for p in week_1.paths]


def test_fixture_directory_holds_only_known_files() -> None:
    assert {p.stem for p in Path(OUTPUT).glob("*.json")} == set(FIXTURES)
