"""Rank fixes by how much path risk they remove.

Candidates are first estimated on the graph by deleting the edges they address and searching
again. The best candidates are then verified by applying the fix to a snapshot copy and
recomputing everything. Only verified numbers are ranked and shown.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from analyzers.model import SnapshotIndex
from attack_paths.analysis import Analysis, RiskContext, search_graph, total_risk
from attack_paths.engine import Bounds
from attack_paths.graph import Edge, EdgeType, Fix
from attack_paths.whatif import FixError, WhatIf, simulate


@dataclass(frozen=True)
class ChokePoint:
    fixes: tuple[Fix, ...]
    edges: tuple[str, ...]  # edges that disappear according to the recomputation
    broken_paths: tuple[str, ...]
    remaining_paths: int
    closed_pairs: int
    risk_before: int
    risk_after: int
    estimated_risk_after: int  # graph-only estimate, kept to show whether it held

    @property
    def risk_removed(self) -> int:
        return self.risk_before - self.risk_after

    @property
    def estimate_held(self) -> bool:
        return self.estimated_risk_after == self.risk_after


@dataclass
class ChokePointReport:
    ranked: list[ChokePoint] = field(default_factory=list)
    plan: list[ChokePoint] = field(default_factory=list)  # greedy sequence, cumulative
    candidates: int = 0
    verified: int = 0
    complete: bool = True  # False if the time budget ended the verification early


def _removes(edge: Edge, chosen: frozenset[str]) -> bool:
    """Estimate: network edges need every opening rule closed; others fall to any listed fix."""
    ids = {f.id for f in edge.fixes}
    if not ids:
        return False
    return ids <= chosen if edge.type is EdgeType.NETWORK_REACH else bool(ids & chosen)


def _candidates(analysis: Analysis) -> dict[frozenset[str], tuple[Fix, ...]]:
    """Every single fix on a path, plus for each hop a set that closes all its parallel edges."""
    out: dict[frozenset[str], tuple[Fix, ...]] = {}
    for scored in analysis.paths:
        for step in scored.path.steps:
            edges = (step.edge, *step.alternatives)
            for edge in edges:
                for fix in edge.fixes:
                    out.setdefault(frozenset({fix.id}), (fix,))
            if all(e.fixes for e in edges):
                cover: dict[str, Fix] = {}
                for edge in edges:
                    if not _removes(edge, frozenset(cover)):
                        needed = edge.fixes if edge.type is EdgeType.NETWORK_REACH else edge.fixes[:1]
                        cover.update({f.id: f for f in needed})
                out.setdefault(frozenset(cover), tuple(cover.values()))
    return out


class ChokePointFinder:
    def __init__(
        self,
        context: RiskContext | None = None,
        bounds: Bounds | None = None,
        expired: Callable[[], bool] = lambda: False,
    ) -> None:
        """``expired`` tells whether the caller's time budget is used up."""
        self.context = context or RiskContext()
        self.bounds = bounds
        self.expired = expired

    def _estimate(self, analysis: Analysis, index: SnapshotIndex, chosen: frozenset[str]) -> int:
        dropped = [e.id for e in analysis.graph.edges.values() if _removes(e, chosen)]
        graph = analysis.graph.without(dropped)
        _, paths, implied = search_graph(graph, index, self.context, self.bounds)
        return total_risk([*paths, *implied])

    def _verify(
        self, analysis: Analysis, fixes: Iterable[Fix], estimate: int
    ) -> tuple[ChokePoint, WhatIf] | None:
        try:
            result = simulate(analysis, fixes, self.context, self.bounds)
        except FixError:
            return None  # e.g. two fixes of one set address the same rule; not a usable candidate
        gone = set(analysis.graph.edges) - set(result.after.graph.edges)
        point = ChokePoint(
            fixes=result.fixes,
            edges=tuple(sorted(gone)),
            broken_paths=tuple(p.path.key for p in result.removed),
            remaining_paths=len(result.after.paths),
            closed_pairs=len(result.closed_pairs),
            risk_before=analysis.total_risk,
            risk_after=result.after.total_risk,
            estimated_risk_after=estimate,
        )
        return point, result

    @staticmethod
    def _shortlist(analysis: Analysis, limit: int) -> list[tuple[frozenset[str], tuple[Fix, ...]]]:
        """Keep the candidates that touch the most path risk, so large graphs stay affordable."""
        weights = []
        for ids, fixes in _candidates(analysis).items():
            touched = sum(
                p.risk.score
                for p in analysis.paths
                if any(all(_removes(e, ids) for e in (s.edge, *s.alternatives)) for s in p.path.steps)
            )
            weights.append((-touched, len(ids), sorted(ids), ids, fixes))
        weights.sort(key=lambda w: w[:3])
        return [(ids, fixes) for touched, _, _, ids, fixes in weights[:limit] if touched]

    def _best(self, analysis: Analysis, verify: int) -> tuple[list[tuple[ChokePoint, WhatIf]], int]:
        index = SnapshotIndex(analysis.snapshot)
        candidates = self._shortlist(analysis, 40)
        estimates = sorted(
            (
                (self._estimate(analysis, index, ids), len(ids), sorted(ids), fixes)
                for ids, fixes in candidates
                if not self.expired()
            ),
            key=lambda c: c[:3],
        )
        verified = [
            v
            for estimate, _, _, fixes in estimates[:verify]
            if estimate < analysis.total_risk
            and not self.expired()
            and (v := self._verify(analysis, fixes, estimate))
        ]
        verified.sort(
            key=lambda v: (-v[0].risk_removed, len(v[0].fixes), -len(v[0].broken_paths), v[0].fixes[0].id)
        )
        return verified, len(_candidates(analysis))

    def report(self, analysis: Analysis, verify: int = 12, plan_steps: int = 5) -> ChokePointReport:
        verified, candidates = self._best(analysis, verify)
        report = ChokePointReport(
            ranked=[p for p, _ in verified if p.risk_removed > 0],
            candidates=candidates,
            verified=len(verified),
        )
        current = analysis
        while current.paths and len(report.plan) < plan_steps:
            options = verified if current is analysis else self._best(current, 3)[0]
            if not options or options[0][0].risk_removed <= 0:
                break
            point, result = options[0]
            report.plan.append(point)
            current = result.after
            if self.expired():
                break
        report.complete = not self.expired()
        return report
