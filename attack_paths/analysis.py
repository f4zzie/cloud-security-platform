"""From snapshot to scored attack paths."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from itertools import groupby
from typing import Any

from analyzers.model import Snapshot, SnapshotIndex
from analyzers.risk import PathInputs, RiskScore, score_path
from analyzers.sensitivity import LEVELS, Override, classify
from attack_paths.builder import INTERNET, GraphBuilder
from attack_paths.engine import Bounds, Path, SearchResult, find_paths
from attack_paths.graph import Assurance, EdgeType, Graph, Node, NodeType

DISCLAIMER = (
    "Paths are derived from configuration only. VALIDATED means every configuration condition was "
    "evaluated and holds; no step was attempted against any system."
)

START_CONDITIONS = {
    NodeType.INTERNET: "Anyone on the internet, or with any AWS account; no prior access.",
    NodeType.EXTERNAL_ACCOUNT: "Control of a principal in the external account.",
    NodeType.IDENTITY_PROVIDER: "A token from the identity provider that satisfies the role's trust policy.",
    NodeType.USER: "Possession of the user's credentials (assumed; configuration cannot show whether they leaked).",
}

_PRIVILEGE = {
    EdgeType.CAN_ESCALATE_TO: (0.7, "passes through privilege escalation"),
    EdgeType.CAN_EXECUTE_ON: (0.6, "gains control of a workload"),
    EdgeType.CAN_ASSUME: (0.5, "assumes a role"),
    EdgeType.RUNS_AS: (0.5, "obtains a workload's role"),
}


@dataclass(frozen=True)
class RiskContext:
    """Inputs that do not come from the snapshot."""

    overrides: Mapping[str, Override] = field(default_factory=dict)
    # asset id -> titles of imported failing findings that indicate a weakness there
    weaknesses: Mapping[str, Sequence[str]] = field(default_factory=dict)
    # (account id, control) pairs that an imported scanner confirmed
    confirmed_controls: frozenset[tuple[str, str]] = frozenset()


@dataclass(frozen=True)
class ScoredPath:
    path: Path
    risk: RiskScore
    title: str
    start_condition: str
    impact: str
    affected: tuple[str, ...]  # asset ids

    def to_dict(self, graph: Graph) -> dict[str, Any]:
        steps = []
        for position, step in enumerate(self.path.steps, start=1):
            steps.append(
                {
                    "position": position,
                    "edge": step.edge.to_dict(),
                    "source": graph.nodes[step.edge.source].to_dict(),
                    "target": graph.nodes[step.edge.target].to_dict(),
                    "alternatives": [
                        {"id": e.id, "type": e.type.value, "technique": e.technique, "assurance": e.assurance.name, "summary": e.summary}
                        for e in step.alternatives
                    ],
                }
            )  # fmt: skip
        fixes = {f.id: f.to_dict() for s in self.path.steps for f in s.edge.fixes}
        return {
            "key": self.path.key,
            "title": self.title,
            "start": graph.nodes[self.path.start].to_dict(),
            "target": graph.nodes[self.path.target].to_dict(),
            "assurance": self.path.assurance.name,
            "start_condition": self.start_condition,
            "impact": self.impact,
            "affected": list(self.affected),
            "permissions": list(dict.fromkeys(p for s in self.path.steps for p in s.edge.permissions)),
            "conditions": list(dict.fromkeys(c for s in self.path.steps for c in s.edge.conditions)),
            "risk": self.risk.to_dict(),
            "steps": steps,
            "fixes": list(fixes.values()),
        }


@dataclass
class Analysis:
    snapshot: Snapshot
    graph: Graph
    search: SearchResult
    paths: list[ScoredPath]
    implied: list[ScoredPath] = field(default_factory=list)  # see engine._separate_implied

    @property
    def keys(self) -> set[str]:
        return {p.path.key for p in self.paths}

    @property
    def total_risk(self) -> int:
        return total_risk([*self.paths, *self.implied])


def total_risk(paths: Sequence[ScoredPath]) -> int:
    """Sum over (start, target) pairs of the worst path's score, so variants count once."""
    return sum(pair_risk(paths).values())


def pair_risk(paths: Sequence[ScoredPath]) -> dict[tuple[str, str], int]:
    worst: dict[tuple[str, str], int] = {}
    for scored in paths:
        worst[scored.path.pair] = max(worst.get(scored.path.pair, 0), scored.risk.score)
    return worst


def select_starts(graph: Graph, index: SnapshotIndex) -> list[str]:
    """Outside parties, plus IAM users that have (or may have) usable credentials."""
    starts = [
        n.id
        for n in graph.nodes.values()
        if n.type in (NodeType.INTERNET, NodeType.EXTERNAL_ACCOUNT, NodeType.IDENTITY_PROVIDER)
    ]
    for user in index.of_type("aws.iam.user"):
        keys_known = not user.is_unknown("access_keys")
        active = any(k.get("status") == "Active" for k in user.get("access_keys", []))
        if active or not keys_known or user.config.get("password_enabled") is not False:
            starts.append(user.id)
    return starts


def select_targets(graph: Graph) -> list[str]:
    return [
        n.id
        for n in graph.nodes.values()
        if n.type is NodeType.ACCOUNT_ADMIN
        or (
            n.type in (NodeType.DATA_STORE, NodeType.SECRET)
            and n.attributes.get("sensitivity") in ("critical", "high")
        )
    ]


class Scorer:
    def __init__(self, graph: Graph, index: SnapshotIndex, context: RiskContext) -> None:
        self.graph = graph
        self.index = index
        self.context = context
        self._sensitive: dict[str, list[Node]] = {}
        for node in graph.nodes.values():
            if node.type in (NodeType.DATA_STORE, NodeType.SECRET) and node.attributes["sensitivity"] in (
                "critical",
                "high",
            ):
                self._sensitive.setdefault(node.account_id, []).append(node)
        self._controls: dict[str, list[tuple[str, float]]] = {}

    def controls(self, account_id: str) -> list[tuple[str, float]]:
        """Detective controls confirmed in the target account."""
        if account_id not in self._controls:
            confirmed = self.context.confirmed_controls

            def present(name: str, asset_type: str, test: Any) -> bool:
                native = any(a.account_id == account_id and test(a) for a in self.index.of_type(asset_type))
                return native or (account_id, name) in confirmed

            options = [
                ("GuardDuty", 0.35, "aws.guardduty.detector", lambda a: a.get("enabled", False)),
                ("CloudTrail", 0.25, "aws.cloudtrail.trail", lambda a: a.get("logging", False) and a.get("multi_region", False)),
                ("AWS Config", 0.15, "aws.config.recorder", lambda a: a.get("recording", False)),
            ]  # fmt: skip
            self._controls[account_id] = [
                (n, share) for n, share, kind, test in options if present(n, kind, test)
            ]
        return self._controls[account_id]

    def score(self, path: Path) -> ScoredPath:
        start, target = self.graph.nodes[path.start], self.graph.nodes[path.target]
        nodes = [self.graph.nodes[n] for n in path.nodes]
        affected: tuple[str, ...] = (target.asset_id,) if target.asset_id else ()
        environment = target.attributes.get("environment", "unknown")
        if target.type is NodeType.ACCOUNT_ADMIN:
            privilege, privilege_reason = 1.0, "ends with administrator access to an account"
            held = self._sensitive.get(target.account_id, [])
            affected = tuple(n.asset_id for n in held if n.asset_id)
            worst = min((LEVELS.index(n.attributes["sensitivity"]) for n in held), default=1)
            sensitivity = LEVELS[worst]
            sensitivity_reason = (
                f"{len(held)} sensitive data store(s) in the account" if held else "administrator access"
            )
            impact = (
                f"Full control of account {target.account_id}, including {len(held)} sensitive data store(s)."
            )
            environment = self._account_environment(target.account_id)
        else:
            candidates = [_PRIVILEGE[s.edge.type] for s in path.steps if s.edge.type in _PRIVILEGE]
            privilege, privilege_reason = max(candidates, default=(0.1, "needs no AWS privileges"))
            sensitivity = target.attributes["sensitivity"]
            sensitivity_reason = f"{target.label}: {target.attributes['sensitivity_source']}"
            last = path.steps[-1]
            types = {last.edge.type, *(e.type for e in last.alternatives)}
            verbs = [
                v for t, v in ((EdgeType.CAN_READ, "read"), (EdgeType.CAN_WRITE, "changed")) if t in types
            ]
            impact = f"The contents of {target.label} could be {' and '.join(verbs) or 'accessed'}."
        override = self.context.overrides.get(target.asset_id or "", Override())
        compute = [self.index.assets[n.asset_id] for n in nodes if n.type is NodeType.COMPUTE and n.asset_id]
        controls = list(self.controls(target.account_id))
        instances = [c for c in compute if c.type == "aws.ec2.instance"]
        if instances and all((c.get("imds") or {}).get("http_tokens") == "required" for c in instances):
            controls.append(("IMDSv2 required", 0.25))
        weaknesses = [
            w
            for a in dict.fromkeys(n.asset_id for n in nodes)
            if a
            for w in self.context.weaknesses.get(a, ())
        ]
        risk = score_path(
            PathInputs(
                start_type=start.type.value,
                assurance=path.assurance.name,
                steps=len(path.steps),
                privilege=privilege,
                privilege_reason=privilege_reason,
                sensitivity=sensitivity,
                sensitivity_reason=sensitivity_reason,
                environment=environment,
                criticality=override.criticality,
                reported_weaknesses=weaknesses,
                controls=controls,
            )
        )
        title = f"{start.label} to {target.label}"
        labels = [n.label for n in nodes[1:-1] if n.type is not NodeType.ENDPOINT]
        via = [name for name, _ in groupby(labels)]  # a function and its role often share a name
        if via:
            title += f" via {', '.join(via[:3])}" + (f" and {len(via) - 3} more" if len(via) > 3 else "")
        return ScoredPath(path, risk, title, START_CONDITIONS[start.type], impact, affected)

    def _account_environment(self, account_id: str) -> str:
        account = self.index.assets.get(f"arn:aws:iam::{account_id}:root")
        if account is None:
            return "unknown"
        return classify(account).environment


def search_graph(
    graph: Graph, index: SnapshotIndex, context: RiskContext, bounds: Bounds | None = None
) -> tuple[SearchResult, list[ScoredPath], list[ScoredPath]]:
    """Search and score; returns the result, the paths to show and the implied ones."""
    search = find_paths(graph, select_starts(graph, index), select_targets(graph), bounds)
    scorer = Scorer(graph, index, context)

    def ranked(found: list[Path]) -> list[ScoredPath]:
        scored = (scorer.score(p) for p in found)
        return sorted(scored, key=lambda p: (-p.risk.score, len(p.path.steps), p.path.key))

    return search, ranked(search.paths), ranked(search.implied)


def analyze(snapshot: Snapshot, context: RiskContext | None = None, bounds: Bounds | None = None) -> Analysis:
    context = context or RiskContext()
    builder = GraphBuilder(snapshot, context.overrides)
    graph = builder.build()
    search, paths, implied = search_graph(graph, builder.index, context, bounds)
    return Analysis(snapshot, graph, search, paths, implied)


def exposure_of(graph: Graph) -> dict[str, tuple[float, str]]:
    """Asset id -> exposure factor from what can touch it directly."""
    out: dict[str, tuple[float, str]] = {}
    ranked = {
        NodeType.INTERNET: (1.0, "reachable from the internet"),
        NodeType.EXTERNAL_ACCOUNT: (0.7, "reachable from an external account"),
        NodeType.IDENTITY_PROVIDER: (0.5, "reachable from an identity provider"),
    }
    for edge in graph.edges.values():
        value = ranked.get(graph.nodes[edge.source].type)
        asset_id = graph.nodes[edge.target].asset_id
        if value and asset_id and value[0] > out.get(asset_id, (0.0, ""))[0]:
            out[asset_id] = value
    return out


__all__ = ["DISCLAIMER", "INTERNET", "Analysis", "Assurance", "RiskContext", "ScoredPath", "analyze"]
