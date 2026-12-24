"""The work of an analysis, counted in operations.

Elapsed time says as much about the machine as about the code: the former test of this file demanded
less than 60 seconds and failed on a busy one. Counts are the same on every machine and in every run.
``scripts/benchmark.py`` measures the time.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from analyzers.iam import authorizer, evaluator
from analyzers.model import Snapshot, SnapshotIndex
from analyzers.network import NetworkAnalyzer
from attack_paths import engine
from attack_paths.analysis import Analysis, analyze, select_starts, select_targets
from attack_paths.building.workbench import Workbench
from attack_paths.engine import Bounds
from scripts.benchmark import fingerprints, organisation, varied

pytestmark = pytest.mark.performance


class Measured:
    def __init__(self, analysis: Analysis, count: Counter[str]) -> None:
        self.analysis, self.count = analysis, count
        self.assets = len(analysis.snapshot.assets)
        self.edges = len(analysis.graph.edges)


@pytest.fixture(scope="module")
def measured() -> Iterator[Callable[[int], Measured]]:
    done: dict[int, Measured] = {}

    def measure(scale: int) -> Measured:
        if scale not in done:
            done[scale] = _measure(organisation(scale))
        return done[scale]

    yield measure


def _measure(snapshot: Snapshot) -> Measured:
    count: Counter[str] = Counter()

    def counting(name: str, original: Callable[..., Any]) -> Callable[..., Any]:
        def run(*args: Any, **kwargs: Any) -> Any:
            count[name] += 1
            return original(*args, **kwargs)

        return run

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(authorizer, "evaluate", counting("policy evaluations", authorizer.evaluate))
        patch.setattr(NetworkAnalyzer, "between", counting("network questions", NetworkAnalyzer.between))
        patch.setattr(engine.heapq, "heappop", counting("search steps", engine.heapq.heappop))
        return Measured(analyze(snapshot), count)


def test_the_measured_organisations_are_the_ones_of_the_audit(measured: Callable[[int], Measured]) -> None:
    assert [(measured(n).assets, measured(n).edges, len(measured(n).analysis.paths)) for n in (1, 2)] == [
        (338, 4_314, 174),
        (658, 16_630, 578),
    ]


def test_policies_are_evaluated_only_where_they_may_matter(measured: Callable[[int], Measured]) -> None:
    """Before December 2026 every pair of a principal and a role was evaluated, several times over:
    18,180 evaluations for the smaller organisation."""
    small, large = measured(1), measured(2)
    print(small.count, large.count)
    for one in (small, large):
        assert one.count["policy evaluations"] <= 1.05 * one.edges
    growth = large.count["policy evaluations"] / small.count["policy evaluations"]
    assert growth <= large.edges / small.edges


def test_every_pair_of_instances_is_asked_about_once(measured: Callable[[int], Measured]) -> None:
    for scale in (1, 2):
        one = measured(scale)
        per_account = 30 * scale
        assert one.count["network questions"] <= 2 * per_account * (per_account - 1)


def test_the_search_stays_within_its_bounds(measured: Callable[[int], Measured]) -> None:
    """From each start a node is entered at most K times, and targets once per way into them; the
    queue used to hold every way into every node, 8 times as many for twice the organisation."""
    for scale in (1, 2):
        one = measured(scale)
        graph = one.analysis.graph
        starts = len(select_starts(graph, SnapshotIndex(one.analysis.snapshot)))
        targets = set(select_targets(graph))
        ways_into_targets = {(e.source, e.target) for e in graph.edges.values() if e.target in targets}
        entered = Bounds().arrivals_per_node * (len(graph.nodes) - len(targets) + len(ways_into_targets))
        assert one.count["search steps"] <= starts * entered
        search = one.analysis.search
        assert search.popped == one.count["search steps"]
        assert 0 < search.expansions <= search.popped
        assert not search.complete
        assert "arrivals_per_node" in search.limits_hit
    growth = measured(2).count["search steps"] / measured(1).count["search steps"]
    assert growth <= 1.1 * measured(2).edges / measured(1).edges


def test_counts_do_not_change_from_run_to_run() -> None:
    assert _measure(organisation(1)).count == _measure(organisation(1)).count


@pytest.mark.parametrize("seed", range(6))
def test_shortcuts_change_no_result(seed: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """With every shortcut turned off, a random organisation gives the same graph and paths."""
    quick = fingerprints(analyze(varied(seed)))
    monkeypatch.setattr(Workbench, "hopeless", lambda *_: False)
    monkeypatch.setattr(Workbench, "once", lambda _, key, decide: decide())
    monkeypatch.setattr(evaluator.OrgLevels, "fixed", lambda *_: None)
    assert fingerprints(analyze(varied(seed))) == quick
