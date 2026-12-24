"""Reading and writing data stores: identity and resource policies, KMS keys, bucket ACLs."""

from __future__ import annotations

import re
from dataclasses import replace

from analyzers.iam.evaluator import Decision, Principal
from analyzers.iam.policy import Policy, parse_policy
from analyzers.iam.tri import Tri
from analyzers.model import Asset
from attack_paths import fixes
from attack_paths.building.workbench import ASSURANCE, INTERNET, READ, WRITE, Workbench, guardrail
from attack_paths.graph import Assurance, Edge, EdgeType, Evidence, Fix


class ResourceEdges:
    def __init__(self, work: Workbench) -> None:
        self.work = work
        self._prefixes: dict[str, set[str]] = {}

    def _may_touch(self, principal: Principal, store: Asset) -> bool:
        """Cheap over-approximation of "some policy could grant access to this store"."""
        policy, unknown = self.work.auth.resource_policy(store)
        if policy is not None or unknown:
            return True
        if not self.work.may(principal, READ[store.type]) and not self.work.may(principal, WRITE[store.type]):
            return False
        prefixes = self._prefixes.get(principal.id)
        if prefixes is None:
            prefixes = {
                re.split(r"[*?]|\$\{", pattern, maxsplit=1)[0]
                for p in principal.identity_policies
                for s in (p.statements if p else ())
                if s.effect == "Allow"
                for pattern in (s.resources or ("*",))
            } | ({""} if None in principal.identity_policies else set())
            self._prefixes[principal.id] = prefixes
        return any(p.startswith(store.id) or store.id.startswith(p) for p in prefixes)

    def data_edges(self, asset: Asset, principal: Principal, settled: bool) -> None:
        for store in self.work.data_stores():
            if settled and store.account_id == asset.account_id:
                continue
            if not self._may_touch(principal, store):
                continue
            self.data_edge(asset.id, principal, store, asset)

    def data_edge(self, source: str, principal: Principal, store: Asset, holder: Asset | None) -> None:
        policy, unknown = self.work.auth.resource_policy(store)
        by_identity_only = holder is not None and policy is None and not unknown
        for write in (False, True):
            edge_type = EdgeType.CAN_WRITE if write else EdgeType.CAN_READ
            if by_identity_only and not self.work.may(principal, (WRITE if write else READ)[store.type]):
                continue
            access = self.work.auth.data_access(principal, store, write)
            if access is None:
                continue
            needed = [(f"{access.action} on {access.resource}", access.decision)]
            allowed, evidence, conditions = self.work.decide(source, store.id, edge_type, needed)
            if allowed is Tri.FALSE:
                continue
            for action, key, decision in access.supporting:
                evidence.append(
                    Evidence(
                        f"{action} on {key}: {decision.reason}",
                        key if key in self.work.index.assets else None,
                    )
                )
            proposals: list[Fix] = []
            if holder is not None:
                proposals.append(fixes.deny_actions(holder, [access.action], access.resource))
            proposals.extend(_resource_fixes(store, access.decision, holder))
            who = self.work.graph.nodes[source].label
            verb = "write to" if write else "read"
            self.work.graph.add_edge(
                Edge(
                    source, store.id, edge_type, ASSURANCE[allowed], f"{who} can {verb} {store.name}", tuple(evidence),
                    permissions=(access.action, *(a for a, _, _ in access.supporting)), conditions=conditions,
                    fixes=tuple(proposals),
                )
            )  # fmt: skip

    def acl_edges(self, bucket: Asset) -> None:
        if bucket.get("object_ownership") == "BucketOwnerEnforced":
            return
        ignored = self.work.auth.public_access_block(bucket, "ignore_public_acls")
        for grant in bucket.get("acl_grants", []):
            if grant["grantee"] not in ("AllUsers", "AuthenticatedUsers") or grant["permission"] not in (
                "READ", "WRITE", "FULL_CONTROL"
            ):  # fmt: skip
                continue
            write = grant["permission"] != "READ"
            edge_type = EdgeType.CAN_WRITE if write else EdgeType.CAN_READ
            if ignored is Tri.TRUE:
                self.work.block(
                    INTERNET,
                    bucket.id,
                    edge_type,
                    "public_access_block",
                    "S3 Block Public Access ignores public ACLs",
                )
                continue
            decision = self._acl_decision(bucket, "s3:PutObject" if write else "s3:GetObject")
            if not decision.possible:
                self.work.block(
                    INTERNET, bucket.id, edge_type, guardrail(decision) or "explicit_deny", decision.reason
                )
                continue
            conditions = list(decision.requirements)
            if not write:
                conditions.append("objects must carry a public-read ACL (object ACLs are not collected)")
            if ignored is Tri.UNKNOWN:
                conditions.append("S3 Block Public Access must not ignore public ACLs (not readable)")
            self.work.graph.add_edge(
                Edge(
                    INTERNET, bucket.id, edge_type, Assurance.CONDITIONAL if conditions else Assurance.VALIDATED,
                    f"The ACL of {bucket.name} grants {grant['permission']} to {grant['grantee']}",
                    (Evidence(f"bucket ACL grants {grant['permission']} to {grant['grantee']}", bucket.id, dict(grant)),),
                    technique="bucket-acl", conditions=tuple(conditions), fixes=(fixes.block_public_access(bucket),),
                )
            )  # fmt: skip

    def _acl_decision(self, bucket: Asset, action: str) -> Decision:
        """What an ACL grant to everyone is worth: a deny in the bucket policy or an RCP still wins."""
        policy, unknown = self.work.auth.resource_policy(bucket)
        grant = parse_policy(
            {"Statement": {"Effect": "Allow", "Principal": "*", "Action": action, "Resource": "*"}}
        ).statements[0]
        name, own = (policy.name, policy.statements) if policy else ("bucket ACL", ())
        variables = policy.variables if policy else True
        combined = Policy(name, (*own, replace(grant, index=len(own), sid="bucket ACL")), variables=variables)
        return self.work.auth.check(
            self.work.auth.anonymous, action, f"{bucket.id}/*", bucket, policy=combined, unknown=unknown
        )


def _resource_fixes(store: Asset, decision: Decision, holder: Asset | None) -> list[Fix]:
    out: list[Fix] = []
    grants = [m for m in decision.matches if m.layer == "resource" and m.effect == "Allow"]
    outside = holder is None or holder.account_id != store.account_id
    # Block Public Access leaves the bucket's own account in.
    if outside and store.type == "aws.s3.bucket" and any(m.grant == "everyone" for m in grants):
        out.append(fixes.block_public_access(store))
    # Inside the account an identity policy may grant the same access, and then the statement is
    # not what the step depends on.
    own = {la.result for la in decision.layers if la.name == "identity"}
    if outside or own == {Tri.FALSE}:
        out.extend(fixes.remove_policy_statement(store, m.statement, m.sid) for m in grants)
    return out
