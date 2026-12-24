"""What each user and role of the snapshot may do itself: administer, assume roles, use data."""

from __future__ import annotations

from analyzers.iam.evaluator import Decision, Principal
from analyzers.iam.tri import Tri
from analyzers.model import Asset
from attack_paths import fixes
from attack_paths.building.escalation import EscalationEdges
from attack_paths.building.resources import ResourceEdges
from attack_paths.building.workbench import ASSURANCE, Workbench, admin_node
from attack_paths.graph import Edge, EdgeType


class IdentityEdges:
    def __init__(self, work: Workbench, resources: ResourceEdges, escalation: EscalationEdges) -> None:
        self.work, self.resources, self.escalation = work, resources, escalation

    def add(self, asset: Asset) -> None:
        principal = self.work.auth.principal(asset.id)
        admin = self.work.admin_decision(asset)
        settled = False
        target = admin_node(asset.account_id)
        allowed, evidence, conditions = self.work.decide(
            asset.id, target, EdgeType.HAS_ADMIN, [("administrator actions", admin)]
        )
        if allowed is not Tri.FALSE:
            grants = _granting_policies(asset, admin)
            self.work.graph.add_edge(
                Edge(
                    asset.id, target, EdgeType.HAS_ADMIN, ASSURANCE[allowed],
                    f"{asset.name} has administrator access to account {asset.account_id}",
                    tuple(evidence), permissions=("*",), conditions=conditions,
                    fixes=(fixes.detach_policies(asset, grants),) if grants else (),
                )
            )  # fmt: skip
            # An administrator can already do everything below inside the account. When only an
            # unreadable policy keeps the result open, the same caveat would apply to every step.
            settled = allowed is Tri.TRUE or not any(m.result is Tri.UNKNOWN for m in admin.matches)
        assumable = self._assume_edges(asset, principal, settled)
        self.resources.data_edges(asset, principal, settled)
        if not settled:
            self.escalation.add(asset, principal, assumable)

    def _assume_edges(self, asset: Asset, principal: Principal, settled: bool) -> list[Asset]:
        assumable: list[Asset] = []
        for role in self.work.roles:
            same_account = role.account_id == asset.account_id
            if role.id == asset.id or (settled and same_account):
                continue
            if self.work.hopeless(principal, "sts:AssumeRole", role) or not self._trust_names(
                role, principal
            ):
                continue
            decision = self.work.auth.check(principal, "sts:AssumeRole", role.id, role)
            allowed, evidence, conditions = self.work.decide(
                asset.id, role.id, EdgeType.CAN_ASSUME, [(f"sts:AssumeRole on {role.name}", decision)]
            )
            if allowed is Tri.FALSE:
                continue
            assumable.append(role)
            self.work.graph.add_edge(
                Edge(
                    asset.id, role.id, EdgeType.CAN_ASSUME, ASSURANCE[allowed],
                    f"{asset.name} can assume role {role.name}"
                    + ("" if same_account else f" in account {role.account_id}"),
                    tuple(evidence), permissions=("sts:AssumeRole",), conditions=conditions,
                    fixes=(fixes.deny_actions(asset, ["sts:AssumeRole"], role.id), *self.work.trust_fixes(role, decision)),
                )
            )  # fmt: skip
        return assumable

    def _trust_names(self, role: Asset, principal: Principal) -> bool:
        policy, unknown = self.work.auth.resource_policy(role)
        if unknown:
            return self.work.may(principal, "sts:AssumeRole")
        for statement in policy.statements if policy else ():
            spec = statement.principal or statement.not_principal
            if spec and (
                spec.everyone or any(principal.account_id in a for a in spec.aws if principal.account_id)
            ):
                return True
        return False


def _granting_policies(asset: Asset, decision: Decision) -> list[str]:
    """Policies attached to the entity itself that carry administrator access."""
    names = {
        m.policy_arn or m.policy for m in decision.matches if m.effect == "Allow" and m.layer == "identity"
    }
    attached = [arn for arn in asset.get("attached_policies", []) if arn in names]
    inline = [p["name"] for p in asset.get("inline_policies", []) if f"{asset.name}/{p['name']}" in names]
    return attached + inline
