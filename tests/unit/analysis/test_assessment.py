"""One pass over the demo organisation: checks, imports, paths and scores agree with each other."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from analyzers.model import Snapshot
from analyzers.sensitivity import Override
from attack_paths.assessment import Assessment, assess
from collectors import importers
from collectors.fixture import FixtureCollector

SAMPLES = Path(importers.__file__).parent / "samples"
RECORDS = "arn:aws:s3:::meridian-customer-records"


@pytest.fixture(scope="module")
def snapshot() -> Snapshot:
    return FixtureCollector("meridian-week-1").collect(lambda _: None)


@pytest.fixture(scope="module")
def plain(snapshot: Snapshot) -> Assessment:
    return assess(snapshot)


def test_only_failing_findings_carry_risk(plain: Assessment) -> None:
    assert plain.findings
    for item in plain.findings:
        assert (item.risk is not None) == (item.result.status.value == "fail")


def test_unknown_results_come_only_from_recorded_gaps(plain: Assessment, snapshot: Snapshot) -> None:
    unknown = {f.result.account_id for f in plain.findings if f.result.status.value == "unknown"}
    assert unknown and unknown <= {g.account_id for g in snapshot.gaps}


def test_assets_score_at_least_as_high_as_their_paths(plain: Assessment) -> None:
    nodes = plain.analysis.graph.nodes
    for path in plain.analysis.paths:
        for node in path.path.nodes:
            if asset_id := nodes[node].asset_id:
                assert plain.asset_risk[asset_id].score >= path.risk.score
                assert plain.on_paths[asset_id] >= 1


def test_sensitivity_override_changes_paths_and_scores(plain: Assessment, snapshot: Snapshot) -> None:
    changed = assess(snapshot, {RECORDS: Override("low", "low")})
    assert plain.on_paths[RECORDS] > 0
    assert changed.on_paths.get(RECORDS, 0) == 0  # no longer a target
    assert changed.asset_risk[RECORDS].score < plain.asset_risk[RECORDS].score


def test_imports_are_related_to_native_results_and_raise_paths(plain: Assessment, snapshot: Snapshot) -> None:
    imported = importers.parse_prowler((SAMPLES / "prowler-meridian.ocsf.json").read_bytes())
    imported += importers.read_custodian_directory(SAMPLES / "custodian")
    result = assess(snapshot, imported=imported)
    assert len(result.links) == len(imported)
    assert {"confirms", "new"} <= set(Counter(link.relation for link in result.links))
    raising = [link for link in result.links if link.raises_risk]
    assert raising and all(link.asset_id for link in raising)
    before = {p.path.key: p.risk.score for p in plain.analysis.paths}
    after = {p.path.key: p.risk.score for p in result.analysis.paths}
    assert before.keys() == after.keys()  # imports influence risk, never which paths exist
    assert before != after
