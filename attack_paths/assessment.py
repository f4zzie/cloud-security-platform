"""One pass from a snapshot to everything the product reports about it."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from analyzers.checks import CheckContext, CheckResult, Status, run_checks
from analyzers.correlation import Correlation, Imported, correlate, path_context
from analyzers.model import Asset, Snapshot
from analyzers.risk import SEVERITY, ContextInputs, RiskScore, Severity, score_asset, score_finding
from analyzers.sensitivity import Classification, Override
from attack_paths.analysis import Analysis, RiskContext, ScoredPath, exposure_of, search_graph
from attack_paths.builder import GraphBuilder
from attack_paths.engine import Bounds
from attack_paths.graph import Assurance, EdgeType, Graph, NodeType


@dataclass(frozen=True)
class AssessedFinding:
    result: CheckResult
    risk: RiskScore | None  # only failing results carry risk


@dataclass
class Assessment:
    analysis: Analysis
    context: RiskContext
    findings: list[AssessedFinding]
    links: list[Correlation]  # parallel to the imported findings passed in
    asset_risk: dict[str, RiskScore]
    classifications: dict[str, Classification]
    on_paths: dict[str, int] = field(default_factory=dict)  # asset id -> number of paths through it


def escalations(graph: Graph) -> dict[str, list[str]]:
    """Ways to administrator access per identity, as the checks take them."""
    out: dict[str, list[str]] = {}
    for edge in graph.edges.values():
        if (
            edge.type is EdgeType.CAN_ESCALATE_TO
            and edge.assurance is Assurance.VALIDATED
            and graph.nodes[edge.target].type is NodeType.ACCOUNT_ADMIN
        ):
            out.setdefault(edge.source, []).append(edge.summary)
    return out


def _path_assets(analysis: Analysis, path: ScoredPath) -> set[str]:
    ids = {analysis.graph.nodes[n].asset_id for n in path.path.nodes}
    return {i for i in ids if i}


def assess(
    snapshot: Snapshot,
    overrides: Mapping[str, Override] | None = None,
    imported: Sequence[Imported] = (),
    bounds: Bounds | None = None,
) -> Assessment:
    overrides = overrides or {}
    builder = GraphBuilder(snapshot, overrides)
    graph, index = builder.build(), builder.index
    checks = CheckContext(index, overrides, escalations(graph))
    results = run_checks(checks)

    native = {(r.check_id, r.asset_id): r.status.value for r in results}
    links = [correlate(item, index, native) for item in imported]
    weaknesses, controls = path_context(zip(imported, links, strict=True))
    context = RiskContext(overrides, weaknesses, controls)
    search, paths, implied = search_graph(graph, index, context, bounds)
    analysis = Analysis(snapshot, graph, search, paths, implied)

    worst_path: dict[str, int] = {}
    on_paths: Counter[str] = Counter()
    for path in paths:
        for asset_id in _path_assets(analysis, path):
            on_paths[asset_id] += 1
            worst_path[asset_id] = max(worst_path.get(asset_id, 0), path.risk.score)
    exposure = exposure_of(graph)
    classes = {a.id: checks.classification(a) for a in snapshot.assets}

    def surroundings(asset: Asset) -> ContextInputs:
        info = classes[asset.id]
        value, reason = exposure.get(asset.id, (0.0, "not reachable from outside"))
        return ContextInputs(
            path_risk=worst_path.get(asset.id, 0),
            exposure=value,
            exposure_reason=reason,
            sensitivity=info.sensitivity,
            sensitivity_reason=info.source,
            environment=info.environment,
            criticality=info.criticality,
        )

    around = {a.id: surroundings(a) for a in snapshot.assets}
    findings: list[AssessedFinding] = []
    worst: dict[str, Severity] = {}
    for result in results:
        risk = None
        if result.status is Status.FAIL:
            risk = score_finding(result.severity, around.get(result.asset_id, ContextInputs()))
            known = worst.get(result.asset_id)
            if known is None or SEVERITY[result.severity] > SEVERITY[known]:
                worst[result.asset_id] = result.severity
        findings.append(AssessedFinding(result, risk))
    asset_risk = {a.id: score_asset(worst.get(a.id), around[a.id]) for a in snapshot.assets}
    return Assessment(analysis, context, findings, links, asset_risk, classes, dict(on_paths))
