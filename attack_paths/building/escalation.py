"""Privilege escalation: the techniques of ``attack_paths.escalation`` applied to one principal."""

from __future__ import annotations

from dataclasses import replace

from analyzers.iam.evaluator import Decision, Principal
from analyzers.iam.policy import parse_policy
from analyzers.iam.tri import Tri
from analyzers.model import Asset
from attack_paths import fixes
from attack_paths.building.workbench import ASSURANCE, Workbench, admin_node
from attack_paths.escalation import BY_ID, TECHNIQUES, Technique
from attack_paths.graph import Assurance, Edge, EdgeType, Evidence

_PASSROLE_DOC = "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html"


class EscalationEdges:
    def __init__(self, work: Workbench) -> None:
        self.work = work

    def add(self, asset: Asset, principal: Principal, assumable: list[Asset]) -> None:
        """Every way to more rights than the principal has. ``assumable`` are roles it can assume."""
        self._self_escalation(asset, principal)
        self._user_takeover(asset, principal)
        self._role_takeover(asset, principal, assumable)
        self._pass_role(asset, principal)
        self._compute_takeover(asset, principal)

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
        allowed, evidence, conditions = self.work.decide(asset.id, target, edge_type, decisions)
        if allowed is Tri.FALSE:
            return False
        conditions += extra_conditions
        self.work.graph.add_edge(
            Edge(
                asset.id, target, edge_type,
                Assurance.CONDITIONAL if conditions else ASSURANCE[allowed],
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
        decision = self.work.auth.admin_access(principal, asset.account_id, assume_identity=True)
        items = [("effect of new permissions", decision)]
        if decision.allowed is Tri.FALSE and principal.boundary is not None:
            kind = "User" if asset.type == "aws.iam.user" else "Role"
            action = f"iam:Delete{kind}PermissionsBoundary"
            removal = self.work.auth.check(principal, action, asset.id, asset)
            if removal.possible:
                free = replace(principal, boundary=None, has_boundary=False)
                items = [
                    (f"{action} on {asset.name}", removal),
                    (
                        "effect without the boundary",
                        self.work.auth.admin_access(free, asset.account_id, True),
                    ),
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
            if group := self.work.index.assets.get(group_arn):
                options.append(("iam-put-group-policy", "iam:PutGroupPolicy", group, ()))
                options.append(("iam-attach-group-policy", "iam:AttachGroupPolicy", group, ()))
        for policy in self._customer_policies(asset):
            options.append(("iam-create-policy-version", "iam:CreatePolicyVersion", policy, ()))
            if len(policy.get("versions", [])) > 1:
                condition = f"another version of policy {policy.name} grants more than the default version"
                options.append(
                    ("iam-set-default-policy-version", "iam:SetDefaultPolicyVersion", policy, (condition,))
                )
        if is_user and self.work.may(principal, "iam:AddUserToGroup"):
            for group in self.work.index.of_type("aws.iam.group"):
                if group.account_id == asset.account_id and group.id not in asset.get("groups", []):
                    joined = replace(principal, identity_policies=self.work.auth.entity_policies(group))
                    if self.work.auth.admin_access(joined, asset.account_id).allowed is Tri.TRUE:
                        options.append(("iam-add-user-to-group", "iam:AddUserToGroup", group, ()))

        effect: list[tuple[str, Decision]] | None = None
        for technique_id, action, resource, conditions in options:
            if not self.work.may(principal, action):
                continue
            effect = effect or self._effective_admin(asset, principal)
            technique = BY_ID[technique_id]
            decision = self.work.auth.check(principal, action, resource.id, resource, policy_arn)
            self._escalate(
                technique, asset, target,
                f"{asset.name} can gain administrator access: {technique.name.lower()} ({resource.name})",
                [(f"{action} on {resource.name}", decision), *effect], ([action], resource.id), conditions,
            )  # fmt: skip

    def _customer_policies(self, asset: Asset) -> list[Asset]:
        arns = list(asset.get("attached_policies", []))
        for group_arn in asset.get("groups", []):
            if group := self.work.index.assets.get(group_arn):
                arns.extend(group.get("attached_policies", []))
        found = (self.work.index.assets.get(arn) for arn in dict.fromkeys(arns))
        return [p for p in found if p is not None and not p.get("aws_managed", False)]

    def _user_takeover(self, asset: Asset, principal: Principal) -> None:
        for user in self.work.index.of_type("aws.iam.user"):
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
                if self.work.may(principal, action) and not self.work.hopeless(principal, action, user):
                    decision = self.work.auth.check(principal, action, user.id, user)
                    self._escalate(
                        technique, asset, user.id, f"{asset.name} can act as user {user.name}: {technique.name.lower()}",
                        [(f"{action} on {user.name}", decision)], ([action], user.id), conditions,
                    )  # fmt: skip

    def _role_takeover(self, asset: Asset, principal: Principal, assumable: list[Asset]) -> None:
        if self.work.may(principal, "iam:UpdateAssumeRolePolicy"):
            statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": asset.id}}
            trust = parse_policy({"Statement": statement}, name="rewritten trust policy")
            for role in self.work.roles:
                if role.id == asset.id or role.account_id != asset.account_id:
                    continue
                if self.work.hopeless(principal, "iam:UpdateAssumeRolePolicy", role):
                    continue
                assume = self.work.auth.check(principal, "sts:AssumeRole", role.id, role, policy=trust)
                decision = self.work.auth.check(principal, "iam:UpdateAssumeRolePolicy", role.id, role)
                self._escalate(
                    BY_ID["iam-update-assume-role-policy"], asset, role.id,
                    f"{asset.name} can rewrite the trust policy of role {role.name} and then assume it",
                    [(f"iam:UpdateAssumeRolePolicy on {role.name}", decision), ("sts:AssumeRole afterwards", assume)],
                    (["iam:UpdateAssumeRolePolicy"], role.id),
                )  # fmt: skip
        technique = BY_ID["iam-modify-assumable-role"]
        for role in assumable:
            if role.account_id != asset.account_id or self.work.admin_decision(role).possible:
                continue
            session = self.work.auth.principal(role.id)
            for action in ("iam:AttachRolePolicy", "iam:PutRolePolicy"):
                if not self.work.may(principal, action):
                    continue
                context = {"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}
                possible = self._escalate(
                    technique, asset, admin_node(asset.account_id),
                    f"{asset.name} can add administrator permissions to role {role.name} and assume it",
                    [
                        (f"{action} on {role.name}", self.work.auth.check(principal, action, role.id, role, context)),
                        (f"sts:AssumeRole on {role.name}", self.work.auth.check(principal, "sts:AssumeRole", role.id, role)),
                        *self._effective_admin(role, session),
                    ],
                    (["iam:AttachRolePolicy", "iam:PutRolePolicy"], role.id),
                )  # fmt: skip
                if possible:
                    break

    def _pass_role(self, asset: Asset, principal: Principal) -> None:
        if not self.work.may(principal, "iam:PassRole"):
            return
        for role in self.work.roles:
            if role.id == asset.id or role.account_id != asset.account_id:
                continue
            if self.work.hopeless(principal, "iam:PassRole", role):
                continue
            passable: dict[str, Decision] = {}
            for technique in TECHNIQUES:
                if technique.kind != "pass_role":
                    continue
                service = technique.service
                trusted = self.work.service_trust(service, role)
                if trusted.allowed is Tri.FALSE:
                    continue
                if service not in passable:
                    context = {"iam:PassedToService": service}
                    passable[service] = self.work.auth.check(
                        principal, "iam:PassRole", role.id, role, context
                    )
                    if passable[service].possible:
                        self._pass_role_edge(asset, role, service, passable[service])
                passing = passable[service]
                actions = technique.permissions[1:]
                if not self.work.may(principal, *actions):
                    continue
                if service == "ec2.amazonaws.com" and not role.get("instance_profiles", []):
                    continue
                decisions = [
                    (f"iam:PassRole on {role.name} to {service}", passing),
                    (f"trust of {service} in {role.name}", trusted),
                    *((a, self._may_create(principal, a, role.account_id)) for a in actions),
                ]
                self._escalate(
                    technique, asset, role.id, f"{asset.name} can act as role {role.name}: {technique.name.lower()}",
                    decisions, (["iam:PassRole"], role.id),
                )  # fmt: skip

    def _may_create(self, principal: Principal, action: str, account_id: str) -> Decision:
        """The action on any resource of its kind in the account."""
        resource = _new_resource(action, account_id)
        return self.work.once(
            ("create", principal.id, action, account_id),
            lambda: self.work.auth.check(principal, action, resource, account_id=account_id),
        )

    def _pass_role_edge(self, asset: Asset, role: Asset, service: str, decision: Decision) -> None:
        self.work.graph.add_edge(
            Edge(
                asset.id, role.id, EdgeType.CAN_PASS_ROLE_TO, ASSURANCE[decision.allowed],
                f"{asset.name} can pass role {role.name} to {service}",
                tuple(self.work.evidence(f"iam:PassRole on {role.name}", decision)), technique=service,
                permissions=("iam:PassRole",), conditions=decision.requirements,
                prerequisites=("Needs a service action that uses the role; not an escalation by itself.",),
                fixes=(fixes.deny_actions(asset, ["iam:PassRole"], role.id),), traversable=False, reference=_PASSROLE_DOC,
            )
        )  # fmt: skip

    def _compute_takeover(self, asset: Asset, principal: Principal) -> None:
        for instance in self.work.index.of_type("aws.ec2.instance"):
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
                if (
                    managed is False
                    or instance.get("state") != "running"
                    or not self.work.may(principal, action)
                ):
                    continue
                decisions = [
                    (
                        f"{action} on {instance.name}",
                        self.work.auth.check(principal, action, instance.id, instance),
                    )
                ]
                if technique_id == "ssm-send-command":
                    decisions.append(
                        (
                            f"{action} on AWS-RunShellScript",
                            self.work.auth.check(principal, action, document, account_id=owner),
                        )
                    )
                unknown = (
                    () if managed else (f"{instance.name} must be managed by Systems Manager (not readable)",)
                )
                self._execute(technique, asset, instance, decisions, unknown)
            technique = BY_ID["ec2-user-data"]
            if self.work.may(principal, *technique.permissions):
                self._execute(
                    technique, asset, instance,
                    [(f"{a} on {instance.name}", self.work.auth.check(principal, a, instance.id, instance)) for a in technique.permissions],
                )  # fmt: skip
        for function in self.work.index.of_type("aws.lambda.function"):
            if function.account_id != asset.account_id:
                continue
            for technique_id in ("lambda-update-code", "lambda-update-configuration"):
                technique = BY_ID[technique_id]
                action = technique.permissions[0]
                if self.work.may(principal, action):
                    decision = self.work.auth.check(principal, action, function.id, function)
                    self._execute(technique, asset, function, [(f"{action} on {function.name}", decision)])

    def _execute(
        self, technique: Technique, asset: Asset, compute: Asset, decisions: list[tuple[str, Decision]],
        conditions: tuple[str, ...] = (),
    ) -> None:  # fmt: skip
        self._escalate(
            technique, asset, compute.id, f"{asset.name} can run code on {compute.name}: {technique.name.lower()}",
            decisions, ([technique.permissions[0]], compute.id), conditions, edge_type=EdgeType.CAN_EXECUTE_ON,
        )  # fmt: skip


def _new_resource(action: str, account_id: str) -> str:
    """The resource a create action is authorised on, as a representative ARN."""
    service, _, _ = action.partition(":")
    kind = {"ec2": "instance/*", "lambda": "function:*", "ecs": "task-definition/*", "glue": "job/*",
            "cloudformation": "stack/*", "codebuild": "project/*", "sagemaker": "notebook-instance/*",
            "states": "stateMachine:*"}[service]  # fmt: skip
    return f"arn:aws:{service}:us-east-1:{account_id}:{kind}"
