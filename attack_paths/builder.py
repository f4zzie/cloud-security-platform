"""Builds the attack graph from a snapshot using the IAM and network engines."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from analyzers.iam.authorizer import Authorizer
from analyzers.iam.evaluator import Decision, Match, Principal
from analyzers.iam.policy import Policy, PrincipalSpec, names_action, parse_policy
from analyzers.iam.tri import Tri, all3
from analyzers.model import Asset, Snapshot, SnapshotIndex
from analyzers.network import (
    Endpoint,
    NetworkAnalyzer,
    Reach,
    database_endpoint,
    format_ports,
    instance_endpoints,
    load_balancer_endpoint,
)
from analyzers.sensitivity import Classification, Override, classify
from attack_paths import fixes
from attack_paths.escalation import BY_ID, TECHNIQUES, Technique
from attack_paths.graph import (
    Assurance,
    BlockedStep,
    Edge,
    EdgeType,
    Evidence,
    Fix,
    Graph,
    Node,
    NodeType,
)

INTERNET = "internet"
ANY_ACCOUNT = "000000000000"  # stands for an AWS account that has no relation to the snapshot

DATA_TYPES = ("aws.s3.bucket", "aws.secretsmanager.secret", "aws.ssm.parameter")
_READ = dict(
    zip(DATA_TYPES, ("s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter"), strict=True)
)
_WRITE = dict(
    zip(DATA_TYPES, ("s3:PutObject", "secretsmanager:PutSecretValue", "ssm:PutParameter"), strict=True)
)
_ASSURANCE = {Tri.TRUE: Assurance.VALIDATED, Tri.UNKNOWN: Assurance.CONDITIONAL}

# Identity providers where anyone can hold an account, with the subject an unrelated tenant gets.
SHARED_IDPS = {
    "token.actions.githubusercontent.com": "repo:unrelated-org/unrelated-repo:ref:refs/heads/main",
    "gitlab.com": "project_path:unrelated-group/unrelated:ref_type:branch:ref:main",
    "app.terraform.io": "organization:unrelated:project:p:workspace:w:run_phase:apply",
}

_CONTROL = {
    "service_control": "scp",
    "resource_control": "rcp",
    "boundary": "boundary",
    "session": "session_policy",
    "identity": "explicit_deny",
    "resource": "explicit_deny",
    "public_access_block": "public_access_block",
}


def admin_node(account_id: str) -> str:
    return f"admin:{account_id}"


def endpoint_node(asset_id: str) -> str:
    return f"{asset_id}#network"


class GraphBuilder:
    def __init__(self, snapshot: Snapshot, overrides: Mapping[str, Override] | None = None) -> None:
        self.index = SnapshotIndex(snapshot)
        self.auth = Authorizer(self.index)
        self.network = NetworkAnalyzer(self.index)
        self.overrides = overrides or {}
        self.graph = Graph()
        self._admin: dict[str, Decision] = {}
        self._allowed_actions: dict[str, bool] = {}
        self._resource_prefixes: dict[str, set[str]] = {}
        self._principals = [
            a
            for a in [*self.index.of_type("aws.iam.user"), *self.index.of_type("aws.iam.role")]
            if not a.get("service_linked", False)
        ]
        self._roles = [a for a in self._principals if a.type == "aws.iam.role"]

    def build(self) -> Graph:
        if self.index.snapshot.provider != "aws":
            return self.graph  # Azure and GCP have inventory and checks only
        self._add_nodes()
        for principal in self._principals:
            self._principal_edges(principal)
        self._account_admin_edges()
        self._outside_edges()
        self._workload_edges()
        self._internet_network_edges()
        self._lateral_edges()
        self._credential_edges()
        return self.graph

    # -- nodes ------------------------------------------------------------------

    def classification(self, asset: Asset) -> Classification:
        account = self.index.assets.get(f"arn:aws:iam::{asset.account_id}:root")
        return classify(asset, self.overrides, account.tags if account else None)

    def _asset_node(self, asset: Asset, node_type: NodeType, **attributes: Any) -> None:
        info = self.classification(asset)
        self.graph.add_node(
            Node(
                asset.id,
                node_type,
                asset.name or asset.id.rsplit("/", 1)[-1],
                asset.account_id,
                asset.region,
                asset.id,
                {
                    "asset_type": asset.type,
                    "sensitivity": info.sensitivity,
                    "sensitivity_source": info.source,
                    "environment": info.environment,
                    **attributes,
                },
            )
        )

    def _add_nodes(self) -> None:
        self.graph.add_node(Node(INTERNET, NodeType.INTERNET, "Internet (anyone)"))
        for account in self.index.snapshot.accounts:
            label = f"Administrator of {account.name or account.id}"
            self.graph.add_node(Node(admin_node(account.id), NodeType.ACCOUNT_ADMIN, label, account.id))
        for asset in self._principals:
            node_type = NodeType.USER if asset.type == "aws.iam.user" else NodeType.ROLE
            self._asset_node(asset, node_type)
        for asset_type in ("aws.ec2.instance", "aws.lambda.function"):
            for asset in self.index.of_type(asset_type):
                self._asset_node(asset, NodeType.COMPUTE)
        for asset_type in (*DATA_TYPES, "aws.rds.instance"):
            for asset in self.index.of_type(asset_type):
                secret = asset_type in ("aws.secretsmanager.secret", "aws.ssm.parameter")
                self._asset_node(asset, NodeType.SECRET if secret else NodeType.DATA_STORE)

    def _endpoint(self, asset: Asset, label: str | None = None) -> str:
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

    # -- decisions to edges -----------------------------------------------------

    def _evidence(self, label: str, decision: Decision) -> list[Evidence]:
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

    def _decide(
        self, source: str, target: str, edge_type: EdgeType, decisions: Iterable[tuple[str, Decision]]
    ) -> tuple[Tri, list[Evidence], tuple[str, ...]]:
        """Combine required permissions; note a blocked step when a guardrail stops it."""
        items = list(decisions)
        allowed = all3(d.allowed for _, d in items)
        if allowed is Tri.FALSE:
            stopped = [d for _, d in items if d.allowed is Tri.FALSE]
            controls = [_guardrail(d) for d in stopped]
            # Only a guardrail counts: every failing permission must have been granted first.
            if controls and all(controls):
                self._block(source, target, edge_type, str(controls[0]), stopped[0].reason)
            return allowed, [], ()
        evidence = [e for label, d in items for e in self._evidence(label, d)]
        conditions = tuple(dict.fromkeys(r for _, d in items for r in d.requirements))
        return allowed, evidence, conditions if allowed is Tri.UNKNOWN else ()

    def _block(self, source: str, target: str, edge_type: EdgeType, control: str, reason: str) -> None:
        step = BlockedStep(source, target, edge_type, control, reason)
        if step not in self.graph.blocked:
            self.graph.blocked.append(step)

    def _may(self, principal: Principal, *actions: str) -> bool:
        """Cheap filter: does any allow statement on the caller's side name each action?"""
        for action in actions:
            key = f"{principal.id}|{action}"
            if key not in self._allowed_actions:
                self._allowed_actions[key] = any(
                    policy is None
                    or any(s.effect == "Allow" and names_action(s, action) for s in policy.statements)
                    for policy in principal.identity_policies
                )
            if not self._allowed_actions[key]:
                return False
        return True

    def _may_touch(self, principal: Principal, store: Asset) -> bool:
        """Cheap over-approximation of "some policy could grant access to this store"."""
        policy, unknown = self.auth.resource_policy(store)
        if policy is not None or unknown:
            return True
        if not self._may(principal, _READ[store.type]) and not self._may(principal, _WRITE[store.type]):
            return False
        prefixes = self._resource_prefixes.get(principal.id)
        if prefixes is None:
            prefixes = {
                re.split(r"[*?]|\$\{", pattern, maxsplit=1)[0]
                for p in principal.identity_policies
                for s in (p.statements if p else ())
                if s.effect == "Allow"
                for pattern in (s.resources or ("*",))
            } | ({""} if None in principal.identity_policies else set())
            self._resource_prefixes[principal.id] = prefixes
        return any(p.startswith(store.id) or store.id.startswith(p) for p in prefixes)

    # -- principals -------------------------------------------------------------

    def admin_decision(self, asset: Asset) -> Decision:
        if asset.id not in self._admin:
            self._admin[asset.id] = self.auth.admin_access(self.auth.principal(asset.id), asset.account_id)
        return self._admin[asset.id]

    def _principal_edges(self, asset: Asset) -> None:
        principal = self.auth.principal(asset.id)
        admin = self.admin_decision(asset)
        settled = False
        target = admin_node(asset.account_id)
        allowed, evidence, conditions = self._decide(
            asset.id, target, EdgeType.HAS_ADMIN, [("administrator actions", admin)]
        )
        if allowed is not Tri.FALSE:
            grants = _granting_policies(asset, admin)
            self.graph.add_edge(
                Edge(
                    asset.id, target, EdgeType.HAS_ADMIN, _ASSURANCE[allowed],
                    f"{asset.name} has administrator access to account {asset.account_id}",
                    tuple(evidence), permissions=("*",), conditions=conditions,
                    fixes=(fixes.detach_policies(asset, grants),) if grants else (),
                )
            )  # fmt: skip
            # An administrator can already do everything below inside the account. When only an
            # unreadable policy keeps the result open, the same caveat would apply to every step.
            settled = allowed is Tri.TRUE or not any(m.result is Tri.UNKNOWN for m in admin.matches)
        assumable = self._assume_edges(asset, principal, settled)
        self._data_edges(asset, principal, settled)
        if not settled:
            self._self_escalation(asset, principal)
            self._user_takeover(asset, principal)
            self._role_takeover(asset, principal, assumable)
            self._pass_role(asset, principal)
            self._compute_takeover(asset, principal)

    def _assume_edges(self, asset: Asset, principal: Principal, settled: bool) -> list[Asset]:
        assumable: list[Asset] = []
        for role in self._roles:
            same_account = role.account_id == asset.account_id
            if role.id == asset.id or (settled and same_account) or not self._trust_names(role, principal):
                continue
            decision = self.auth.check(principal, "sts:AssumeRole", role.id, role)
            allowed, evidence, conditions = self._decide(
                asset.id, role.id, EdgeType.CAN_ASSUME, [(f"sts:AssumeRole on {role.name}", decision)]
            )
            if allowed is Tri.FALSE:
                continue
            assumable.append(role)
            self.graph.add_edge(
                Edge(
                    asset.id, role.id, EdgeType.CAN_ASSUME, _ASSURANCE[allowed],
                    f"{asset.name} can assume role {role.name}"
                    + ("" if same_account else f" in account {role.account_id}"),
                    tuple(evidence), permissions=("sts:AssumeRole",), conditions=conditions,
                    fixes=(fixes.deny_actions(asset, ["sts:AssumeRole"], role.id), *_trust_fixes(role, decision)),
                )
            )  # fmt: skip
        return assumable

    def _trust_names(self, role: Asset, principal: Principal) -> bool:
        policy, unknown = self.auth.resource_policy(role)
        if unknown:
            return self._may(principal, "sts:AssumeRole")
        for statement in policy.statements if policy else ():
            spec = statement.principal or statement.not_principal
            if spec and (
                spec.everyone or any(principal.account_id in a for a in spec.aws if principal.account_id)
            ):
                return True
        return False

    def _data_edges(self, asset: Asset, principal: Principal, settled: bool) -> None:
        for store in self._data_stores():
            if settled and store.account_id == asset.account_id:
                continue
            if not self._may_touch(principal, store):
                continue
            self._data_edge(asset.id, principal, store, asset)

    def _data_stores(self) -> list[Asset]:
        return [a for t in DATA_TYPES for a in self.index.of_type(t)]

    def _data_edge(self, source: str, principal: Principal, store: Asset, holder: Asset | None) -> None:
        for write in (False, True):
            edge_type = EdgeType.CAN_WRITE if write else EdgeType.CAN_READ
            access = self.auth.data_access(principal, store, write)
            if access is None:
                continue
            needed = [(f"{access.action} on {access.resource}", access.decision)]
            allowed, evidence, conditions = self._decide(source, store.id, edge_type, needed)
            if allowed is Tri.FALSE:
                continue
            for action, key, decision in access.supporting:
                evidence.append(
                    Evidence(
                        f"{action} on {key}: {decision.reason}", key if key in self.index.assets else None
                    )
                )
            proposals: list[Fix] = []
            if holder is not None:
                proposals.append(fixes.deny_actions(holder, [access.action], access.resource))
            proposals.extend(_resource_fixes(store, access.decision, holder))
            who = self.graph.nodes[source].label
            verb = "write to" if write else "read"
            self.graph.add_edge(
                Edge(
                    source, store.id, edge_type, _ASSURANCE[allowed], f"{who} can {verb} {store.name}", tuple(evidence),
                    permissions=(access.action, *(a for a, _, _ in access.supporting)), conditions=conditions,
                    fixes=tuple(proposals),
                )
            )  # fmt: skip

    # -- privilege escalation ---------------------------------------------------

    def _escalate(
        self,
        technique: Technique,
        asset: Asset,
        target: str,
        summary: str,
        decisions: list[tuple[str, Decision]],
        deny: tuple[list[str], str],
        extra_conditions: tuple[str, ...] = (),
        extra_evidence: tuple[Evidence, ...] = (),
        edge_type: EdgeType = EdgeType.CAN_ESCALATE_TO,
    ) -> bool:
        """Add the edge if the decisions permit it; tells whether they did."""
        allowed, evidence, conditions = self._decide(asset.id, target, edge_type, decisions)
        if allowed is Tri.FALSE:
            return False
        conditions += extra_conditions
        self.graph.add_edge(
            Edge(
                asset.id, target, edge_type,
                Assurance.CONDITIONAL if conditions else _ASSURANCE[allowed],
                summary, (*evidence, *extra_evidence), technique=technique.id, permissions=technique.permissions,
                prerequisites=(technique.prerequisites,), conditions=conditions,
                fixes=(fixes.deny_actions(asset, *deny),), reference=technique.reference,
            )
        )  # fmt: skip
        return True

    def _effective_admin(self, asset: Asset, principal: Principal) -> list[tuple[str, Decision]]:
        """Would administrator permissions be effective, given SCPs and the boundary?

        If only the boundary stands in the way and the caller may remove it, that permission
        becomes a further requirement instead.
        """
        decision = self.auth.admin_access(principal, asset.account_id, assume_identity=True)
        items = [("effect of new permissions", decision)]
        if decision.allowed is Tri.FALSE and principal.boundary is not None:
            kind = "User" if asset.type == "aws.iam.user" else "Role"
            action = f"iam:Delete{kind}PermissionsBoundary"
            removal = self.auth.check(principal, action, asset.id, asset)
            if removal.possible:
                free = replace(principal, boundary=None, has_boundary=False)
                items = [
                    (f"{action} on {asset.name}", removal),
                    ("effect without the boundary", self.auth.admin_access(free, asset.account_id, True)),
                ]
        return items

    def _self_escalation(self, asset: Asset, principal: Principal) -> None:
        is_user = asset.type == "aws.iam.user"
        target = admin_node(asset.account_id)
        policy_arn = {"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}
        options: list[tuple[str, str, Asset, tuple[str, ...]]] = []  # technique, action, resource, conditions
        for technique_id in ("iam-put-user-policy", "iam-attach-user-policy") if is_user else (
            "iam-put-role-policy", "iam-attach-role-policy"
        ):  # fmt: skip
            options.append((technique_id, BY_ID[technique_id].permissions[0], asset, ()))
        for group_arn in asset.get("groups", []):
            if group := self.index.assets.get(group_arn):
                options.append(("iam-put-group-policy", "iam:PutGroupPolicy", group, ()))
                options.append(("iam-attach-group-policy", "iam:AttachGroupPolicy", group, ()))
        for policy in self._customer_policies(asset):
            options.append(("iam-create-policy-version", "iam:CreatePolicyVersion", policy, ()))
            if len(policy.get("versions", [])) > 1:
                condition = f"another version of policy {policy.name} grants more than the default version"
                options.append(
                    ("iam-set-default-policy-version", "iam:SetDefaultPolicyVersion", policy, (condition,))
                )
        if is_user and self._may(principal, "iam:AddUserToGroup"):
            for group in self.index.of_type("aws.iam.group"):
                if group.account_id == asset.account_id and group.id not in asset.get("groups", []):
                    joined = replace(principal, identity_policies=self.auth.entity_policies(group))
                    if self.auth.admin_access(joined, asset.account_id).allowed is Tri.TRUE:
                        options.append(("iam-add-user-to-group", "iam:AddUserToGroup", group, ()))

        effect: list[tuple[str, Decision]] | None = None
        for technique_id, action, resource, conditions in options:
            if not self._may(principal, action):
                continue
            effect = effect or self._effective_admin(asset, principal)
            technique = BY_ID[technique_id]
            decision = self.auth.check(principal, action, resource.id, resource, policy_arn)
            self._escalate(
                technique, asset, target,
                f"{asset.name} can gain administrator access: {technique.name.lower()} ({resource.name})",
                [(f"{action} on {resource.name}", decision), *effect], ([action], resource.id), conditions,
            )  # fmt: skip

    def _customer_policies(self, asset: Asset) -> list[Asset]:
        arns = list(asset.get("attached_policies", []))
        for group_arn in asset.get("groups", []):
            if group := self.index.assets.get(group_arn):
                arns.extend(group.get("attached_policies", []))
        found = (self.index.assets.get(arn) for arn in dict.fromkeys(arns))
        return [p for p in found if p is not None and not p.get("aws_managed", False)]

    def _user_takeover(self, asset: Asset, principal: Principal) -> None:
        for user in self.index.of_type("aws.iam.user"):
            if user.id == asset.id or user.account_id != asset.account_id:
                continue
            password = user.config.get("password_enabled")
            options: list[tuple[str, tuple[str, ...]]] = []
            if len(user.get("access_keys", [])) < 2:
                options.append(("iam-create-access-key", ()))
            if password is not True:
                unknown = (
                    ()
                    if password is False
                    else (f"user {user.name} must have no console password (not readable)",)
                )
                options.append(("iam-create-login-profile", unknown))
            if password is not False:
                needs = [] if password else [f"user {user.name} must have a console password (not readable)"]
                if user.config.get("mfa_devices") != 0:
                    needs.append(f"the second factor of user {user.name} must be available to the caller")
                options.append(("iam-update-login-profile", tuple(needs)))
            for technique_id, conditions in options:
                technique = BY_ID[technique_id]
                action = technique.permissions[0]
                if self._may(principal, action):
                    decision = self.auth.check(principal, action, user.id, user)
                    self._escalate(
                        technique, asset, user.id, f"{asset.name} can act as user {user.name}: {technique.name.lower()}",
                        [(f"{action} on {user.name}", decision)], ([action], user.id), conditions,
                    )  # fmt: skip

    def _role_takeover(self, asset: Asset, principal: Principal, assumable: list[Asset]) -> None:
        if self._may(principal, "iam:UpdateAssumeRolePolicy"):
            for role in self._roles:
                if role.id == asset.id or role.account_id != asset.account_id:
                    continue
                trust = parse_policy(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "sts:AssumeRole",
                            "Principal": {"AWS": asset.id},
                        }
                    },
                    name="rewritten trust policy",
                )
                assume = self.auth.check(principal, "sts:AssumeRole", role.id, role, policy=trust)
                decision = self.auth.check(principal, "iam:UpdateAssumeRolePolicy", role.id, role)
                self._escalate(
                    BY_ID["iam-update-assume-role-policy"], asset, role.id,
                    f"{asset.name} can rewrite the trust policy of role {role.name} and then assume it",
                    [(f"iam:UpdateAssumeRolePolicy on {role.name}", decision), ("sts:AssumeRole afterwards", assume)],
                    (["iam:UpdateAssumeRolePolicy"], role.id),
                )  # fmt: skip
        technique = BY_ID["iam-modify-assumable-role"]
        for role in assumable:
            if role.account_id != asset.account_id or self.admin_decision(role).possible:
                continue
            session = self.auth.principal(role.id)
            for action in ("iam:AttachRolePolicy", "iam:PutRolePolicy"):
                if not self._may(principal, action):
                    continue
                context = {"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}
                possible = self._escalate(
                    technique, asset, admin_node(asset.account_id),
                    f"{asset.name} can add administrator permissions to role {role.name} and assume it",
                    [
                        (f"{action} on {role.name}", self.auth.check(principal, action, role.id, role, context)),
                        (f"sts:AssumeRole on {role.name}", self.auth.check(principal, "sts:AssumeRole", role.id, role)),
                        *self._effective_admin(role, session),
                    ],
                    (["iam:AttachRolePolicy", "iam:PutRolePolicy"], role.id),
                )  # fmt: skip
                if possible:
                    break

    def _pass_role(self, asset: Asset, principal: Principal) -> None:
        if not self._may(principal, "iam:PassRole"):
            return
        for role in self._roles:
            if role.id == asset.id or role.account_id != asset.account_id:
                continue
            passable: set[str] = set()
            for technique in TECHNIQUES:
                if technique.kind != "pass_role":
                    continue
                service = technique.service
                trusted = self.auth.check(self.auth.service(service), "sts:AssumeRole", role.id, role)
                if trusted.allowed is Tri.FALSE:
                    continue
                passing = self.auth.check(
                    principal, "iam:PassRole", role.id, role,
                    {"iam:PassedToService": service},
                )  # fmt: skip
                if passing.possible and service not in passable:
                    passable.add(service)
                    self._pass_role_edge(asset, role, service, passing)
                actions = technique.permissions[1:]
                if not self._may(principal, *actions):
                    continue
                if service == "ec2.amazonaws.com" and not role.get("instance_profiles", []):
                    continue
                decisions = [
                    (f"iam:PassRole on {role.name} to {service}", passing),
                    (f"trust of {service} in {role.name}", trusted),
                    *(
                        (a, self.auth.check(principal, a, _new_resource(a, role), account_id=role.account_id))
                        for a in actions
                    ),
                ]
                self._escalate(
                    technique, asset, role.id, f"{asset.name} can act as role {role.name}: {technique.name.lower()}",
                    decisions, (["iam:PassRole"], role.id),
                )  # fmt: skip

    def _pass_role_edge(self, asset: Asset, role: Asset, service: str, decision: Decision) -> None:
        self.graph.add_edge(
            Edge(
                asset.id, role.id, EdgeType.CAN_PASS_ROLE_TO, _ASSURANCE[decision.allowed],
                f"{asset.name} can pass role {role.name} to {service}",
                tuple(self._evidence(f"iam:PassRole on {role.name}", decision)), technique=service,
                permissions=("iam:PassRole",), conditions=decision.requirements,
                prerequisites=("Needs a service action that uses the role; not an escalation by itself.",),
                fixes=(fixes.deny_actions(asset, ["iam:PassRole"], role.id),), traversable=False, reference=_PASSROLE_DOC,
            )
        )  # fmt: skip

    def _compute_takeover(self, asset: Asset, principal: Principal) -> None:
        for instance in self.index.of_type("aws.ec2.instance"):
            if instance.account_id != asset.account_id or instance.get("state") not in ("running", "stopped"):
                continue
            region, owner = instance.region, instance.account_id
            managed = instance.config.get("ssm_managed")
            documents = {
                "ssm-send-command": f"arn:aws:ssm:{region}::document/AWS-RunShellScript",
                "ssm-start-session": f"arn:aws:ssm:{region}:{owner}:document/SSM-SessionManagerRunShell",
            }
            for technique_id, document in documents.items():
                technique = BY_ID[technique_id]
                action = technique.permissions[0]
                if managed is False or instance.get("state") != "running" or not self._may(principal, action):
                    continue
                decisions = [
                    (
                        f"{action} on {instance.name}",
                        self.auth.check(principal, action, instance.id, instance),
                    )
                ]
                if technique_id == "ssm-send-command":
                    decisions.append(
                        (
                            f"{action} on AWS-RunShellScript",
                            self.auth.check(principal, action, document, account_id=owner),
                        )
                    )
                unknown = (
                    () if managed else (f"{instance.name} must be managed by Systems Manager (not readable)",)
                )
                self._execute(technique, asset, instance, decisions, unknown)
            technique = BY_ID["ec2-user-data"]
            if self._may(principal, *technique.permissions):
                self._execute(
                    technique, asset, instance,
                    [(f"{a} on {instance.name}", self.auth.check(principal, a, instance.id, instance)) for a in technique.permissions],
                )  # fmt: skip
        for function in self.index.of_type("aws.lambda.function"):
            if function.account_id != asset.account_id:
                continue
            for technique_id in ("lambda-update-code", "lambda-update-configuration"):
                technique = BY_ID[technique_id]
                action = technique.permissions[0]
                if self._may(principal, action):
                    decision = self.auth.check(principal, action, function.id, function)
                    self._execute(technique, asset, function, [(f"{action} on {function.name}", decision)])

    def _execute(
        self, technique: Technique, asset: Asset, compute: Asset, decisions: list[tuple[str, Decision]],
        conditions: tuple[str, ...] = (),
    ) -> None:  # fmt: skip
        self._escalate(
            technique, asset, compute.id, f"{asset.name} can run code on {compute.name}: {technique.name.lower()}",
            decisions, ([technique.permissions[0]], compute.id), conditions, edge_type=EdgeType.CAN_EXECUTE_ON,
        )  # fmt: skip

    # -- administrators of one account reaching another -------------------------

    def _account_admin_edges(self) -> None:
        for account in self.index.snapshot.accounts:
            node = admin_node(account.id)
            for resource in [*self._roles, *self._data_stores()]:
                if resource.account_id == account.id:
                    continue
                for candidate in self._named_principals(resource, account.id):
                    principal = replace(
                        self.auth.external(candidate, account.id),
                        scp_levels=self.auth.org_levels(account, "scp_levels"),
                    )
                    if account.org_id:
                        extra = {"aws:PrincipalOrgID": account.org_id}
                        principal = replace(
                            principal, context=principal.context.merged(type(principal.context)(extra))
                        )
                    self._outside_edge(node, principal, resource)

    def _named_principals(self, resource: Asset, account_id: str | None = None) -> list[str]:
        """AWS principals in a resource policy that belong to the account (or to none we know)."""
        policy, _ = self.auth.resource_policy(resource)
        out: list[str] = []
        for statement in policy.statements if policy else ():
            if statement.effect != "Allow" or not statement.principal:
                continue
            for name in statement.principal.aws:
                owner = _owner(name)
                if owner is None:
                    continue  # an orphaned unique id: the principal no longer exists
                if (account_id and owner == account_id) or (
                    account_id is None and owner not in self.index.accounts
                ):
                    out.append(f"arn:aws:iam::{owner}:root" if name.isdigit() else name)
            if statement.principal.everyone and account_id:
                out.append(f"arn:aws:iam::{account_id}:root")
        return list(dict.fromkeys(out))

    # -- external accounts, identity providers and the public ---------------------

    def _outside_edges(self) -> None:
        anyone = self.auth.external(f"arn:aws:iam::{ANY_ACCOUNT}:role/anyone", ANY_ACCOUNT)
        anyone = replace(
            anyone,
            context=anyone.context.merged(
                type(anyone.context)({}, ["aws:PrincipalOrgID", "aws:PrincipalOrgPaths"])
            ),
        )
        for resource in [*self._roles, *self._data_stores()]:
            policy, _ = self.auth.resource_policy(resource)
            open_to_all = any(
                s.principal and s.principal.everyone for s in (policy.statements if policy else ())
            )
            if resource.type == "aws.s3.bucket":
                self._data_edge(INTERNET, self.auth.anonymous, resource, None)
                self._acl_edges(resource)
            elif open_to_all:
                self._outside_edge(INTERNET, anyone, resource)
            for name in self._named_principals(resource):
                owner = _owner(name) or ""
                node = self.graph.add_node(
                    Node(f"external:{owner}", NodeType.EXTERNAL_ACCOUNT, f"External account {owner}", owner)
                )
                self._outside_edge(node, self.auth.external(name, owner), resource)
        for role in self._roles:
            self._federation_edges(role)

    def _outside_edge(self, node: str, principal: Principal, resource: Asset) -> None:
        if resource.type != "aws.iam.role":
            self._data_edge(node, principal, resource, None)
            return
        decision = self.auth.check(principal, "sts:AssumeRole", resource.id, resource)
        allowed, evidence, conditions = self._decide(
            node, resource.id, EdgeType.CAN_ASSUME, [(f"sts:AssumeRole on {resource.name}", decision)]
        )
        if allowed is Tri.FALSE:
            return
        label = "Any AWS account" if node == INTERNET else self.graph.nodes[node].label
        proposals = _trust_fixes(resource, decision)
        if node.startswith("external:") and allowed is Tri.TRUE:
            statement = _first_grant(decision)
            if statement is not None:
                proposals = (
                    fixes.restrict_trust(
                        resource, statement.statement, "StringEquals", "sts:ExternalId", "<unique id agreed with the third party>",
                        f"Require an external ID to assume role {resource.name}",
                    ),
                    *proposals,
                )  # fmt: skip
        self.graph.add_edge(
            Edge(
                node, resource.id, EdgeType.CAN_ASSUME, _ASSURANCE[allowed], f"{label} can assume role {resource.name}",
                tuple(evidence), permissions=("sts:AssumeRole",), conditions=conditions, fixes=proposals,
            )
        )  # fmt: skip

    def _acl_edges(self, bucket: Asset) -> None:
        if bucket.get("object_ownership") == "BucketOwnerEnforced":
            return
        ignored = self.auth.public_access_block(bucket, "ignore_public_acls")
        for grant in bucket.get("acl_grants", []):
            if grant["grantee"] not in ("AllUsers", "AuthenticatedUsers") or grant["permission"] not in (
                "READ", "WRITE", "FULL_CONTROL"
            ):  # fmt: skip
                continue
            write = grant["permission"] != "READ"
            edge_type = EdgeType.CAN_WRITE if write else EdgeType.CAN_READ
            if ignored is Tri.TRUE:
                self._block(
                    INTERNET,
                    bucket.id,
                    edge_type,
                    "public_access_block",
                    "S3 Block Public Access ignores public ACLs",
                )
                continue
            decision = self._acl_decision(bucket, "s3:PutObject" if write else "s3:GetObject")
            if not decision.possible:
                self._block(
                    INTERNET, bucket.id, edge_type, _guardrail(decision) or "explicit_deny", decision.reason
                )
                continue
            conditions = list(decision.requirements)
            if not write:
                conditions.append("objects must carry a public-read ACL (object ACLs are not collected)")
            if ignored is Tri.UNKNOWN:
                conditions.append("S3 Block Public Access must not ignore public ACLs (not readable)")
            self.graph.add_edge(
                Edge(
                    INTERNET, bucket.id, edge_type, Assurance.CONDITIONAL if conditions else Assurance.VALIDATED,
                    f"The ACL of {bucket.name} grants {grant['permission']} to {grant['grantee']}",
                    (Evidence(f"bucket ACL grants {grant['permission']} to {grant['grantee']}", bucket.id, dict(grant)),),
                    technique="bucket-acl", conditions=tuple(conditions), fixes=(fixes.block_public_access(bucket),),
                )
            )  # fmt: skip

    def _acl_decision(self, bucket: Asset, action: str) -> Decision:
        """What an ACL grant to everyone is worth: a deny in the bucket policy or an RCP still wins."""
        policy, unknown = self.auth.resource_policy(bucket)
        grant = parse_policy(
            {"Statement": {"Effect": "Allow", "Principal": "*", "Action": action, "Resource": "*"}}
        ).statements[0]
        name, own = (policy.name, policy.statements) if policy else ("bucket ACL", ())
        variables = policy.variables if policy else True
        combined = Policy(name, (*own, replace(grant, index=len(own), sid="bucket ACL")), variables=variables)
        return self.auth.check(
            self.auth.anonymous, action, f"{bucket.id}/*", bucket, policy=combined, unknown=unknown
        )

    def _federation_edges(self, role: Asset) -> None:
        policy, _ = self.auth.resource_policy(role)
        providers = {
            p for s in (policy.statements if policy else ()) if s.principal for p in s.principal.federated
        }
        for provider in sorted(providers):
            saml = ":saml-provider/" in provider
            host = provider.split("-provider/", 1)[-1]
            action = "sts:AssumeRoleWithSAML" if saml else "sts:AssumeRoleWithWebIdentity"
            caller = Principal("federated", provider, context=self.auth.service(provider).context)
            asset = self.index.assets.get(provider)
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
                anyone = self.auth.check(caller, action, role.id, role, {**base, f"{host}:sub": shared})
                if anyone.allowed is Tri.TRUE:
                    self._federated_edge(
                        INTERNET, role, host, action, anyone, f"Any {host} tenant can assume role {role.name}"
                    )
            decision = self.auth.check(caller, action, role.id, role, base)
            if not decision.possible:
                continue
            node = self.graph.add_node(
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
        allowed, evidence, conditions = self._decide(
            node, role.id, EdgeType.CAN_ASSUME, [(f"{action} on {role.name}", decision)]
        )
        if allowed is Tri.FALSE:
            return
        if action == "sts:AssumeRoleWithSAML":
            conditions += (
                f"{host} must issue an assertion for role {role.name} (assignments live in the provider)",
            )
        grant = _first_grant(decision)
        proposals: tuple[Fix, ...] = ()
        if grant is not None and action == "sts:AssumeRoleWithWebIdentity":
            proposals = (
                fixes.restrict_trust(
                    role, grant.statement, "StringEquals", f"{host}:sub", "repo:<org>/<repo>:ref:refs/heads/<branch>",
                    f"Restrict role {role.name} to one exact subject of {host}",
                ),
            )  # fmt: skip
        self.graph.add_edge(
            Edge(
                node, role.id, EdgeType.CAN_ASSUME, Assurance.CONDITIONAL if conditions else _ASSURANCE[allowed], summary,
                tuple(evidence), technique=host,
                permissions=(action,), conditions=conditions, fixes=proposals,
            )
        )  # fmt: skip

    # -- workloads and network ----------------------------------------------------

    def _workload_edges(self) -> None:
        for instance in self.index.of_type("aws.ec2.instance"):
            profile = instance.get("instance_profile_arn")
            if not profile or instance.get("state") != "running":
                continue
            role = next((r for r in self._roles if profile in r.get("instance_profiles", [])), None)
            if role is None:
                continue
            imds = instance.get("imds") or {}
            if imds.get("http_endpoint") == "disabled":
                self._block(
                    instance.id,
                    role.id,
                    EdgeType.RUNS_AS,
                    "imds",
                    "the instance metadata service is disabled",
                )
                continue
            optional = imds.get("http_tokens") != "required"
            detail = (
                "IMDSv1 is accepted, so a request forgery flaw is enough"
                if optional
                else "IMDSv2 is required"
            )
            self._runs_as(instance, role, "ec2.amazonaws.com", f"instance profile {profile}; {detail}")
        for function in self.index.of_type("aws.lambda.function"):
            found = self.index.assets.get(function.get("role_arn", ""))
            if found is not None:
                self._runs_as(function, found, "lambda.amazonaws.com", f"execution role {found.id}")

    def _runs_as(self, compute: Asset, role: Asset, service: str, how: str) -> None:
        decision = self.auth.check(self.auth.service(service), "sts:AssumeRole", role.id, role)
        allowed, evidence, conditions = self._decide(
            compute.id, role.id, EdgeType.RUNS_AS, [(f"trust of {service} in {role.name}", decision)]
        )
        if allowed is Tri.FALSE:
            return
        self.graph.add_edge(
            Edge(
                compute.id, role.id, EdgeType.RUNS_AS, _ASSURANCE[allowed],
                f"Code on {compute.name} holds the credentials of role {role.name}",
                (Evidence(how, compute.id), *evidence), conditions=conditions, fixes=(fixes.detach_role(compute, role.id),),
            )
        )  # fmt: skip

    def _internet_network_edges(self) -> None:
        for instance in self.index.of_type("aws.ec2.instance"):
            if instance.get("state") != "running":
                continue
            for endpoint in instance_endpoints(instance, public_only=True):
                reach = self.network.from_internet(endpoint)
                if self._reach_edge(INTERNET, instance, reach, "The internet"):
                    self._potential_execution(instance, reach.ports)
        for balancer in self.index.of_type("aws.elbv2.load_balancer"):
            if balancer.get("scheme") != "internet-facing":
                continue
            source = load_balancer_endpoint(balancer)
            if self._reach_edge(INTERNET, balancer, self.network.from_internet(source), "The internet"):
                self._target_edges(balancer, source)
        for database in self.index.of_type("aws.rds.instance"):
            if database.get("publicly_accessible"):
                reach = self.network.from_internet(database_endpoint(database))
                if self._reach_edge(INTERNET, database, reach, "The internet"):
                    self._potential_login(database)
        for function in self.index.of_type("aws.lambda.function"):
            self._function_url_edge(function)

    def _target_edges(self, balancer: Asset, source: Endpoint) -> None:
        for target in balancer.get("targets", []):
            instance = (
                self.index.short("aws.ec2.instance", target["id"]) if target["type"] == "instance" else None
            )
            function = self.index.assets.get(target["id"]) if target["type"] == "lambda" else None
            if function is not None:
                evidence = (
                    Evidence(
                        f"{balancer.name} forwards requests to {function.name}", balancer.id, dict(target)
                    ),
                )
                node = self._endpoint(function, f"{function.name} (behind {balancer.name})")
                self.graph.add_edge(
                    Edge(
                        endpoint_node(balancer.id), node, EdgeType.NETWORK_REACH, Assurance.VALIDATED,
                        f"{balancer.name} forwards requests to {function.name}", evidence,
                    )
                )  # fmt: skip
                self._potential_execution(function, [])
                continue
            if instance is None or instance.get("state") != "running":
                continue
            port = int(target["port"])
            for endpoint in instance_endpoints(instance):
                target_side = replace(endpoint, ports=((port, port),))
                reach = self.network.between(
                    replace(source, ports=((port, port),), addresses=()), target_side
                )
                if balancer.get("lb_type") == "network":
                    reach = _either_address(
                        reach, self.network.from_clients(target_side, source.security_groups)
                    )
                if self._reach_edge(endpoint_node(balancer.id), instance, reach, balancer.name):
                    self._potential_execution(instance, reach.ports)

    def _reach_edge(self, source: str, target: Asset, reach: Reach, who: str) -> bool:
        if reach.state is Tri.FALSE:
            if "network ACL" in reach.blocked_by:
                node = self._endpoint(target)
                self._block(source, node, EdgeType.NETWORK_REACH, "nacl", reach.blocked_by)
            return False
        node = self._endpoint(target)
        proposals = [fixes.restrict_ingress(self.index.assets[r["security_group"]], r) for r in reach.rules]
        evidence = [Evidence(text, target.id) for text in reach.evidence] or [
            Evidence("network placement", target.id)
        ]
        ports = format_ports(reach.ports)
        edge = Edge(
            source, node, EdgeType.NETWORK_REACH, _ASSURANCE[reach.state],
            f"{who} can open TCP connections to {target.name} on {ports}",
            tuple(evidence), conditions=tuple(reach.requirements), fixes=_unique(proposals),
        )  # fmt: skip
        known = self.graph.edges.get(edge.id)
        if known is not None and known.summary != edge.summary:
            # Another interface or target port: a way of its own, which its own fixes must close.
            edge = replace(edge, technique=f"port {ports}")
        self.graph.add_edge(edge)
        return True

    def _potential_execution(self, compute: Asset, ports: list[tuple[int, int]]) -> None:
        imds = compute.get("imds") or {}
        optional = imds.get("http_tokens") == "optional"
        where = f" on {format_ports(ports)}" if ports else ""
        need = f"A flaw in the service listening{where}, or valid credentials for it."
        if optional:
            need += " IMDSv1 is accepted, so a request forgery flaw would expose the role credentials."
        self.graph.add_edge(
            Edge(
                endpoint_node(compute.id), compute.id, EdgeType.POTENTIAL_EXECUTION, Assurance.THEORETICAL,
                f"A flaw in the exposed service could give code execution on {compute.name}",
                (Evidence(f"{compute.name} accepts connections{where}; its software was not assessed", compute.id),),
                prerequisites=(need,),
            )
        )  # fmt: skip

    def _potential_login(self, database: Asset) -> None:
        self.graph.add_edge(
            Edge(
                endpoint_node(database.id), database.id, EdgeType.CAN_READ, Assurance.THEORETICAL,
                f"Valid credentials would give access to {database.name}",
                (Evidence(f"{database.name} accepts connections; its accounts were not assessed", database.id),),
                prerequisites=("Valid database credentials, or a flaw in the database engine.",),
            )
        )  # fmt: skip

    def _function_url_edge(self, function: Asset) -> None:
        url = function.get("function_url")
        if not url or url.get("auth_type") != "NONE":
            return
        node = endpoint_node(function.id)
        caller = self.auth.anonymous
        open_url = self.auth.check(
            caller, "lambda:InvokeFunctionUrl", function.id, function, {"lambda:FunctionUrlAuthType": "NONE"}
        )
        allowed, evidence, conditions = self._decide(
            INTERNET, node, EdgeType.NETWORK_REACH, [("lambda:InvokeFunctionUrl", open_url)]
        )
        if allowed is Tri.FALSE:
            return
        invoke = self.auth.check(
            caller, "lambda:InvokeFunction", function.id, function, {"lambda:InvokedViaFunctionUrl": "true"}
        )
        if invoke.allowed is not Tri.TRUE:
            conditions += (
                "the function URL must predate October 2025, because newer URLs also need lambda:InvokeFunction to be public",
            )
        self._endpoint(function, f"{function.name} (function URL)")
        self.graph.add_edge(
            Edge(
                INTERNET, node, EdgeType.NETWORK_REACH, Assurance.CONDITIONAL if conditions else Assurance.VALIDATED,
                f"Anyone can call the URL of function {function.name}",
                (Evidence("the function URL has auth type NONE", function.id, dict(url)), *evidence),
                conditions=conditions, fixes=(fixes.require_function_auth(function),),
            )
        )  # fmt: skip
        self._potential_execution(function, [])

    def _lateral_edges(self) -> None:
        """Reach from a controlled instance to its neighbours, for instances something can reach."""
        instances = [i for i in self.index.of_type("aws.ec2.instance") if i.get("state") == "running"]
        entered = {e.target for e in self.graph.edges.values()}
        queue = [i for i in instances if i.id in entered]
        seen = {i.id for i in queue}
        while queue:
            source = queue.pop()
            for near in instance_endpoints(source):
                for target in instances:
                    if target.id == source.id or target.account_id != source.account_id:
                        continue
                    for far in instance_endpoints(target):
                        if self._reach_edge(source.id, target, self.network.between(near, far), source.name):
                            self._potential_execution(target, self.network.between(near, far).ports)
                            if target.id not in seen:
                                seen.add(target.id)
                                queue.append(target)
                for database in self.index.of_type("aws.rds.instance"):
                    if self._reach_edge(
                        source.id,
                        database,
                        self.network.between(near, database_endpoint(database)),
                        source.name,
                    ):
                        self._potential_login(database)

    def _credential_edges(self) -> None:
        for database in self.index.of_type("aws.rds.instance"):
            secret = self.index.assets.get(database.get("master_user_secret_arn", ""))
            if secret is None:
                continue
            endpoint = endpoint_node(database.id)
            public = any(e.source == INTERNET and e.target == endpoint for e in self.graph.edges.values())
            conditions = () if public else (f"the holder must have network access to {database.name}",)
            self.graph.add_edge(
                Edge(
                    secret.id, database.id, EdgeType.CREDENTIAL_FOR,
                    Assurance.VALIDATED if public else Assurance.CONDITIONAL,
                    f"Secret {secret.name} holds the master credentials of {database.name}",
                    (Evidence(f"{database.name} names {secret.id} as its master user secret", database.id),),
                    conditions=conditions,
                )
            )  # fmt: skip


_PASSROLE_DOC = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html"


def _either_address(own: Reach, client: Reach) -> Reach:
    """A Network Load Balancer passes on either its own address or the client's, depending on a
    target group attribute that is not collected. Only what holds in both cases is certain."""
    if own.state is client.state:
        return client if client.state is not Tri.FALSE else own
    if Tri.TRUE not in (own.state, client.state):
        return own if own.state is Tri.UNKNOWN else client
    reach, setting = (client, "on") if client.state is Tri.TRUE else (own, "off")
    need = f"client IP preservation of the target group must be {setting} (not collected; on by default)"
    return Reach(Tri.UNKNOWN, reach.ports, reach.evidence, [need], rules=reach.rules)


def _guardrail(decision: Decision) -> str | None:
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


def _granting_policies(asset: Asset, decision: Decision) -> list[str]:
    """Policies attached to the entity itself that carry administrator access."""
    names = {
        m.policy_arn or m.policy for m in decision.matches if m.effect == "Allow" and m.layer == "identity"
    }
    attached = [arn for arn in asset.get("attached_policies", []) if arn in names]
    inline = [p["name"] for p in asset.get("inline_policies", []) if f"{asset.name}/{p['name']}" in names]
    return attached + inline


def _first_grant(decision: Decision) -> Match | None:
    return next((m for m in decision.matches if m.layer == "resource" and m.effect == "Allow"), None)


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


def _owner(principal: str) -> str | None:
    if principal.isdigit():
        return principal
    parts = principal.split(":", 5)
    return parts[4] if len(parts) == 6 and parts[4].isdigit() else None


def _new_resource(action: str, role: Asset) -> str:
    """The resource a create action is authorised on, as a representative ARN."""
    service, _, _ = action.partition(":")
    kind = {"ec2": "instance/*", "lambda": "function:*", "ecs": "task-definition/*", "glue": "job/*",
            "cloudformation": "stack/*", "codebuild": "project/*", "sagemaker": "notebook-instance/*",
            "states": "stateMachine:*"}[service]  # fmt: skip
    return f"arn:aws:{service}:us-east-1:{role.account_id}:{kind}"


def _unique(items: Iterable[Fix]) -> tuple[Fix, ...]:
    return tuple({f.id: f for f in items}.values())
