"""Ways in from outside the snapshot: other accounts, identity providers and the public."""

from __future__ import annotations

from dataclasses import replace

from analyzers.iam.evaluator import Decision, Principal
from analyzers.iam.tri import Tri
from analyzers.model import Asset
from attack_paths import fixes
from attack_paths.building.resources import ResourceEdges
from attack_paths.building.workbench import ASSURANCE, INTERNET, Workbench, admin_node, first_grant
from attack_paths.graph import Assurance, Edge, EdgeType, Fix, Node, NodeType

ANY_ACCOUNT = "000000000000"  # stands for an AWS account that has no relation to the snapshot

# Identity providers where anyone can hold an account, with the subject an unrelated tenant gets.
SHARED_IDPS = {
    "token.actions.githubusercontent.com": "repo:unrelated-org/unrelated-repo:ref:refs/heads/main",
    "gitlab.com": "project_path:unrelated-group/unrelated:ref_type:branch:ref:main",
    "app.terraform.io": "organization:unrelated:project:p:workspace:w:run_phase:apply",
}


class FederationEdges:
    def __init__(self, work: Workbench, resources: ResourceEdges) -> None:
        self.work, self.resources = work, resources

    def add(self) -> None:
        self._account_admin_edges()
        self._outside_edges()

    def _account_admin_edges(self) -> None:
        for account in self.work.index.snapshot.accounts:
            node = admin_node(account.id)
            for resource in [*self.work.roles, *self.work.data_stores()]:
                if resource.account_id == account.id:
                    continue
                for candidate in self._named_principals(resource, account.id):
                    principal = replace(
                        self.work.auth.external(candidate, account.id),
                        scp_levels=self.work.auth.org_levels(account, "scp_levels"),
                    )
                    if account.org_id:
                        extra = {"aws:PrincipalOrgID": account.org_id}
                        principal = replace(
                            principal, context=principal.context.merged(type(principal.context)(extra))
                        )
                    self._outside_edge(node, principal, resource)

    def _named_principals(self, resource: Asset, account_id: str | None = None) -> list[str]:
        """AWS principals in a resource policy that belong to the account (or to none we know)."""
        policy, _ = self.work.auth.resource_policy(resource)
        out: list[str] = []
        for statement in policy.statements if policy else ():
            if statement.effect != "Allow" or not statement.principal:
                continue
            for name in statement.principal.aws:
                owner = _owner(name)
                if owner is None:
                    continue  # an orphaned unique id: the principal no longer exists
                if (account_id and owner == account_id) or (
                    account_id is None and owner not in self.work.index.accounts
                ):
                    out.append(f"arn:aws:iam::{owner}:root" if name.isdigit() else name)
            if statement.principal.everyone and account_id:
                out.append(f"arn:aws:iam::{account_id}:root")
        return list(dict.fromkeys(out))

    def _outside_edges(self) -> None:
        anyone = self.work.auth.external(f"arn:aws:iam::{ANY_ACCOUNT}:role/anyone", ANY_ACCOUNT)
        anyone = replace(
            anyone,
            context=anyone.context.merged(
                type(anyone.context)({}, ["aws:PrincipalOrgID", "aws:PrincipalOrgPaths"])
            ),
        )
        for resource in [*self.work.roles, *self.work.data_stores()]:
            policy, _ = self.work.auth.resource_policy(resource)
            open_to_all = any(
                s.principal and s.principal.everyone for s in (policy.statements if policy else ())
            )
            if resource.type == "aws.s3.bucket":
                self.resources.data_edge(INTERNET, self.work.auth.anonymous, resource, None)
                self.resources.acl_edges(resource)
            elif open_to_all:
                self._outside_edge(INTERNET, anyone, resource)
            for name in self._named_principals(resource):
                owner = _owner(name) or ""
                node = self.work.graph.add_node(
                    Node(f"external:{owner}", NodeType.EXTERNAL_ACCOUNT, f"External account {owner}", owner)
                )
                self._outside_edge(node, self.work.auth.external(name, owner), resource)
        for role in self.work.roles:
            self._federation_edges(role)

    def _outside_edge(self, node: str, principal: Principal, resource: Asset) -> None:
        if resource.type != "aws.iam.role":
            self.resources.data_edge(node, principal, resource, None)
            return
        decision = self.work.auth.check(principal, "sts:AssumeRole", resource.id, resource)
        allowed, evidence, conditions = self.work.decide(
            node, resource.id, EdgeType.CAN_ASSUME, [(f"sts:AssumeRole on {resource.name}", decision)]
        )
        if allowed is Tri.FALSE:
            return
        label = "Any AWS account" if node == INTERNET else self.work.graph.nodes[node].label
        proposals = self.work.trust_fixes(resource, decision)
        if node.startswith("external:") and allowed is Tri.TRUE:
            statement = first_grant(decision)
            if statement is not None:
                proposals = (
                    fixes.restrict_trust(
                        resource, statement.statement, "StringEquals", "sts:ExternalId", "<unique id agreed with the third party>",
                        f"Require an external ID to assume role {resource.name}",
                    ),
                    *proposals,
                )  # fmt: skip
        self.work.graph.add_edge(
            Edge(
                node, resource.id, EdgeType.CAN_ASSUME, ASSURANCE[allowed], f"{label} can assume role {resource.name}",
                tuple(evidence), permissions=("sts:AssumeRole",), conditions=conditions, fixes=proposals,
            )
        )  # fmt: skip

    def _federation_edges(self, role: Asset) -> None:
        policy, _ = self.work.auth.resource_policy(role)
        providers = {
            p for s in (policy.statements if policy else ()) if s.principal for p in s.principal.federated
        }
        for provider in sorted(providers):
            saml = ":saml-provider/" in provider
            host = provider.split("-provider/", 1)[-1]
            action = "sts:AssumeRoleWithSAML" if saml else "sts:AssumeRoleWithWebIdentity"
            caller = Principal("federated", provider, context=self.work.auth.service(provider).context)
            asset = self.work.index.assets.get(provider)
            clients = asset.get("client_ids", []) if asset else []
            # The audience is chosen by the workflow, limited to the provider's registered clients.
            base = (
                {"SAML:aud": "https://signin.aws.amazon.com/saml"}
                if saml
                else {f"{host}:aud": clients[0]}
                if clients
                else {}
            )
            shared = SHARED_IDPS.get(host)
            if shared:
                anyone = self.work.auth.check(caller, action, role.id, role, {**base, f"{host}:sub": shared})
                if anyone.allowed is Tri.TRUE:
                    self._federated_edge(
                        INTERNET, role, host, action, anyone, f"Any {host} tenant can assume role {role.name}"
                    )
            decision = self.work.auth.check(caller, action, role.id, role, base)
            if not decision.possible:
                continue
            node = self.work.graph.add_node(
                Node(
                    f"idp:{role.account_id}:{host}",
                    NodeType.IDENTITY_PROVIDER,
                    f"Identities from {host}",
                    role.account_id,
                )
            )
            self._federated_edge(
                node,
                role,
                host,
                action,
                decision,
                f"Matching identities from {host} can assume role {role.name}",
            )

    def _federated_edge(
        self, node: str, role: Asset, host: str, action: str, decision: Decision, summary: str
    ) -> None:
        allowed, evidence, conditions = self.work.decide(
            node, role.id, EdgeType.CAN_ASSUME, [(f"{action} on {role.name}", decision)]
        )
        if allowed is Tri.FALSE:
            return
        if action == "sts:AssumeRoleWithSAML":
            conditions += (
                f"{host} must issue an assertion for role {role.name} (assignments live in the provider)",
            )
        grant = first_grant(decision)
        proposals: tuple[Fix, ...] = ()
        if grant is not None and action == "sts:AssumeRoleWithWebIdentity":
            proposals = (
                fixes.restrict_trust(
                    role, grant.statement, "StringEquals", f"{host}:sub", "repo:<org>/<repo>:ref:refs/heads/<branch>",
                    f"Restrict role {role.name} to one exact subject of {host}",
                ),
            )  # fmt: skip
        self.work.graph.add_edge(
            Edge(
                node, role.id, EdgeType.CAN_ASSUME, Assurance.CONDITIONAL if conditions else ASSURANCE[allowed], summary,
                tuple(evidence), technique=host,
                permissions=(action,), conditions=conditions, fixes=proposals,
            )
        )  # fmt: skip


def _owner(principal: str) -> str | None:
    if principal.isdigit():
        return principal
    parts = principal.split(":", 5)
    return parts[4] if len(parts) == 6 and parts[4].isdigit() else None
