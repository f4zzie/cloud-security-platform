"""What every part of the graph construction shares.

The workbench holds the snapshot, the two engines and the graph. It turns decisions of the IAM engine
into edges with evidence, records the steps that a guardrail stops, and remembers answers that many
principals or roles have in common.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from analyzers.iam.authorizer import Authorizer
from analyzers.iam.evaluator import Decision, Match, PolicySet, Principal
from analyzers.iam.patterns import resource_match
from analyzers.iam.policy import PrincipalSpec
from analyzers.iam.tri import Tri, all3
from analyzers.model import Asset, Snapshot, SnapshotIndex
from analyzers.network import NetworkAnalyzer
from analyzers.sensitivity import Classification, Override, classify
from attack_paths import fixes
from attack_paths.graph import Assurance, BlockedStep, EdgeType, Evidence, Fix, Graph, Node, NodeType

INTERNET = "internet"

DATA_TYPES = ("aws.s3.bucket", "aws.secretsmanager.secret", "aws.ssm.parameter")

ASSURANCE = {Tri.TRUE: Assurance.VALIDATED, Tri.UNKNOWN: Assurance.CONDITIONAL}

_CONTROL = {
    "service_control": "scp",
    "resource_control": "rcp",
    "boundary": "boundary",
    "session": "session_policy",
    "identity": "explicit_deny",
    "resource": "explicit_deny",
    "public_access_block": "public_access_block",
}

READ = dict(
    zip(DATA_TYPES, ("s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter"), strict=True)
)

WRITE = dict(
    zip(DATA_TYPES, ("s3:PutObject", "secretsmanager:PutSecretValue", "ssm:PutParameter"), strict=True)
)


class Workbench:
    def __init__(self, snapshot: Snapshot, overrides: Mapping[str, Override] | None = None) -> None:
        self.index = SnapshotIndex(snapshot)
        self.auth = Authorizer(self.index)
        self.network = NetworkAnalyzer(self.index)
        self.overrides = overrides or {}
        self.graph = Graph()
        self._admin: dict[str, Decision] = {}
        self._allowed_actions: dict[str, bool] = {}
        self._claims: dict[tuple[str, str], _Claim | None] = {}
        self._gates: dict[tuple[str, str], frozenset[str] | None] = {}
        self._remembered: dict[tuple[str, ...], Decision] = {}
        self._role_trust_fixes: dict[tuple[str, tuple[int, ...]], tuple[Fix, ...]] = {}
        self.principals = [
            a
            for a in [*self.index.of_type("aws.iam.user"), *self.index.of_type("aws.iam.role")]
            if not a.get("service_linked", False)
        ]
        self.roles = [a for a in self.principals if a.type == "aws.iam.role"]

    def classification(self, asset: Asset) -> Classification:
        account = self.index.assets.get(f"arn:aws:iam::{asset.account_id}:root")
        return classify(asset, self.overrides, account.tags if account else None)

    def admin_decision(self, asset: Asset) -> Decision:
        if asset.id not in self._admin:
            self._admin[asset.id] = self.auth.admin_access(self.auth.principal(asset.id), asset.account_id)
        return self._admin[asset.id]

    def endpoint(self, asset: Asset, label: str | None = None) -> str:
        node = Node(
            endpoint_node(asset.id),
            NodeType.ENDPOINT,
            label or f"{asset.name} (network)",
            asset.account_id,
            asset.region,
            asset.id,
            {"asset_type": asset.type},
        )
        return self.graph.add_node(node)

    def evidence(self, label: str, decision: Decision) -> list[Evidence]:
        """Allow statements that carry the decision, then the layers that were checked."""
        out = [
            Evidence(
                f"{m.source} ({m.sid}) allows {label}",
                m.policy_arn if m.policy_arn in self.index.assets else None,
                m.to_dict(),
            )
            for m in decision.matches
            if m.effect == "Allow" and m.layer in ("identity", "resource")
        ]
        checked = ", ".join(
            f"{la.name.replace('_', ' ')}: {la.result.name.lower()}" for la in decision.layers
        )
        out.append(Evidence(f"{label}: {decision.reason}" + (f" [{checked}]" if checked else "")))
        return out

    def decide(
        self, source: str, target: str, edge_type: EdgeType, decisions: Iterable[tuple[str, Decision]]
    ) -> tuple[Tri, list[Evidence], tuple[str, ...]]:
        """Combine required permissions; note a blocked step when a guardrail stops it."""
        items = list(decisions)
        allowed = all3(d.allowed for _, d in items)
        if allowed is Tri.FALSE:
            stopped = [d for _, d in items if d.allowed is Tri.FALSE]
            controls = [guardrail(d) for d in stopped]
            # Only a guardrail counts: every failing permission must have been granted first.
            if controls and all(controls):
                self.block(source, target, edge_type, str(controls[0]), stopped[0].reason)
            return allowed, [], ()
        evidence = [e for label, d in items for e in self.evidence(label, d)]
        conditions = tuple(dict.fromkeys(r for _, d in items for r in d.requirements))
        return allowed, evidence, conditions if allowed is Tri.UNKNOWN else ()

    def block(self, source: str, target: str, edge_type: EdgeType, control: str, reason: str) -> None:
        self.graph.block(BlockedStep(source, target, edge_type, control, reason))

    def may(self, principal: Principal, *actions: str) -> bool:
        """Cheap filter: does any allow statement on the caller's side name each action?"""
        for action in actions:
            key = f"{principal.id}|{action}"
            if key not in self._allowed_actions:
                self._allowed_actions[key] = any(
                    policy is None or any(s.effect == "Allow" for s in policy.naming(action))
                    for policy in principal.identity_policies
                )
            if not self._allowed_actions[key]:
                return False
        return True

    def claim(self, principal: Principal, action: str) -> _Claim | None:
        """Where the caller's own policies allow the action; None if that takes an evaluation."""
        key = (principal.id, action)
        if key not in self._claims:
            self._claims[key] = _work_out_claim(principal, action)
        return self._claims[key]

    def gate(self, asset: Asset, action: str) -> frozenset[str] | None:
        """Principals that the resource's policy may allow the action directly; None if anyone."""
        key = (asset.id, action)
        if key not in self._gates:
            policy, unknown = self.auth.resource_policy(asset)
            limits = self.auth.org_levels(self.index.accounts.get(asset.account_id), "rcp_levels")
            named: set[str] | None = None if unknown or _may_deny(limits, action) else set()
            for statement in policy.naming(action) if policy else ():
                spec = statement.principal
                if named is None or statement.effect == "Deny" or spec is None or spec.everyone:
                    named = None
                    break
                named.update(spec.aws)
            self._gates[key] = None if named is None else frozenset(named)
        return self._gates[key]

    def hopeless(self, principal: Principal, action: str, asset: Asset) -> bool:
        """Is the request refused without a guardrail deserving the credit for it?

        Most pairs of a principal and a resource have nothing to do with each other. That is certain
        without an evaluation if the caller's policies allow the action only on other resources, the
        resource's own policy does not name the caller, and no deny statement mentions the action.
        """
        claim = self.claim(principal, action)
        if claim is None or claim.covers(asset.id):
            return False
        gate = self.gate(asset, action)
        return gate is not None and principal.id not in gate

    def once(self, key: tuple[str, ...], decide: Callable[[], Decision]) -> Decision:
        """Answers that many roles or techniques share."""
        if key not in self._remembered:
            self._remembered[key] = decide()
        return self._remembered[key]

    def trust_fixes(self, role: Asset, decision: Decision) -> tuple[Fix, ...]:
        used = tuple(m.statement for m in decision.matches if m.layer == "resource" and m.effect == "Allow")
        key = (role.id, used)
        if key not in self._role_trust_fixes:
            self._role_trust_fixes[key] = _trust_fixes(role, decision)
        return self._role_trust_fixes[key]

    def service_trust(self, service: str, role: Asset) -> Decision:
        """May the service act with the role?"""
        return self.once(
            ("trust", service, role.id),
            lambda: self.auth.check(self.auth.service(service), "sts:AssumeRole", role.id, role),
        )

    def data_stores(self) -> list[Asset]:
        return [a for t in DATA_TYPES for a in self.index.of_type(t)]


def admin_node(account_id: str) -> str:
    return f"admin:{account_id}"


def endpoint_node(asset_id: str) -> str:
    return f"{asset_id}#network"


@dataclass(frozen=True)
class _Claim:
    """Resources on which the caller's own policies allow one action."""

    exact: frozenset[str]
    patterns: tuple[str, ...]

    def covers(self, resource: str) -> bool:
        return resource in self.exact or any(resource_match(p, resource) for p in self.patterns)


def _may_deny(levels: Sequence[PolicySet] | None, action: str) -> bool:
    policies = [p for level in levels or () for p in level]
    return any(p is not None and any(s.effect == "Deny" for s in p.naming(action)) for p in policies)


def _work_out_claim(principal: Principal, action: str) -> _Claim | None:
    limits = [[principal.boundary], principal.session_policies, *(principal.scp_levels or ())]
    if None in principal.identity_policies or _may_deny([principal.identity_policies, *limits], action):
        return None
    named: set[str] = set()
    for policy in principal.identity_policies:
        for statement in policy.naming(action) if policy else ():
            if statement.resources is None or any("${" in r for r in statement.resources):
                return None
            named.update(statement.resources)
    wild = {r for r in named if "*" in r or "?" in r}
    return _Claim(frozenset(named - wild), tuple(sorted(wild)))


def _trust_fixes(role: Asset, decision: Decision) -> tuple[Fix, ...]:
    out: list[Fix] = []
    for match in decision.matches:
        if match.layer != "resource" or match.effect != "Allow":
            continue
        raw = role.config["trust_policy"]["Statement"]
        statement = (raw if isinstance(raw, list) else [raw])[match.statement]
        spec = PrincipalSpec.parse(statement.get("Principal", {}))
        out.extend(fixes.remove_trust(role, match.statement, label) for label in spec.labels())
    return tuple(out)


def guardrail(decision: Decision) -> str | None:
    """The control that stopped an otherwise granted request, or None if nothing granted it."""
    granted = any(m.effect == "Allow" and m.layer in ("identity", "resource") for m in decision.matches)
    if not granted:
        return None
    for match in decision.matches:
        if match.effect == "Deny" and match.result is Tri.TRUE:
            return "kms" if ":kms:" in decision.reason else _CONTROL[match.layer]
    if decision.reason.startswith("kms:"):
        return "kms"
    results = {la.name: la.result for la in decision.layers}
    for name in ("service_control", "resource_control", "boundary", "public_access_block"):
        if results.get(name) is Tri.FALSE and results.get("identity") is not Tri.FALSE:
            return _CONTROL[name]
    return None


def first_grant(decision: Decision) -> Match | None:
    return next((m for m in decision.matches if m.layer == "resource" and m.effect == "Allow"), None)
