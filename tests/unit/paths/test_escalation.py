"""Each catalogued technique: found when all permissions exist, absent when any one is missing."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from attack_paths.builder import GraphBuilder, admin_node
from attack_paths.escalation import NOT_COVERED, TECHNIQUES
from attack_paths.graph import Assurance, Edge, EdgeType
from attack_paths.whatif import apply_fixes
from collectors.authoring import ALLOW_ALL, SnapshotBuilder, allow, deny, policy, rule, trust

NOW = datetime(2026, 12, 1, tzinfo=UTC)
A = "111111111111"
USER, ROLE = f"arn:aws:iam::{A}:user/actor", f"arn:aws:iam::{A}:role/actor"
Setup = Callable[[SnapshotBuilder], dict[str, Any]]


def nothing(b: SnapshotBuilder) -> dict[str, Any]:
    return {}


def in_group(b: SnapshotBuilder) -> dict[str, Any]:
    return {"groups": [b.group("team")]}


def admin_group(b: SnapshotBuilder) -> dict[str, Any]:
    b.group("admins", attached=[b.admin_policy()])
    return {}


def attached(versions: int) -> Setup:
    return lambda b: {"attached": [b.managed_policy("own", policy(allow("logs:Get*")), versions=versions)]}


def other_user(**config: Any) -> Setup:
    def setup(b: SnapshotBuilder) -> dict[str, Any]:
        b.user("victim", **config)
        return {}

    return setup


def target_role(service: str = "ec2.amazonaws.com", **config: Any) -> Setup:
    def setup(b: SnapshotBuilder) -> dict[str, Any]:
        b.role("victim", trust({"Service": service}), **config)
        return {}

    return setup


def assumable(b: SnapshotBuilder) -> dict[str, Any]:
    b.role("victim", trust({"AWS": b.arn("iam", "root")}))
    return {}


def instance(b: SnapshotBuilder) -> dict[str, Any]:
    b.instance("victim", "subnet-x", [], ssm_managed=True)
    return {}


def function(b: SnapshotBuilder) -> dict[str, Any]:
    b.function("victim", b.role("fn", trust({"Service": "lambda.amazonaws.com"})))
    return {}


def holder(service: str) -> Setup:
    """A stack or build project that acts with the role ``victim``."""

    def setup(b: SnapshotBuilder) -> dict[str, Any]:
        role = b.role("victim", trust({"Service": service}))
        b.stack("app", role) if service.startswith("cloudformation") else b.build_project("app", role)
        return {}

    return setup


def saml_role(b: SnapshotBuilder) -> dict[str, Any]:
    provider = b.arn("iam", "saml-provider/corp")
    audience = {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}
    b.role("victim", trust({"Federated": provider}, "sts:AssumeRoleWithSAML", Condition=audience))
    return {}


def bucket(b: SnapshotBuilder) -> dict[str, Any]:
    b.bucket("victim")
    return {}


def secret(b: SnapshotBuilder) -> dict[str, Any]:
    b.secret("victim")
    return {}


def readable_but_for_the_key(b: SnapshotBuilder) -> dict[str, Any]:
    """The caller may read the bucket; the key's policy admits identity policies, which are silent."""
    key = b.key("victim")
    b.bucket("victim", encryption={"algorithm": "aws:kms", "kms_key_arn": key}, policy=policy(
        {"Effect": "Allow", "Principal": {"AWS": USER}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::victim/*"}
    ))  # fmt: skip
    return {}


VICTIM_USER, VICTIM_ROLE = f"arn:aws:iam::{A}:user/victim", f"arn:aws:iam::{A}:role/victim"
VICTIM_INSTANCE = f"arn:aws:ec2:us-east-1:{A}:instance/i-victim"
VICTIM_SECRET = f"arn:aws:secretsmanager:us-east-1:{A}:secret:victim-AbCdEf"
VICTIM_FUNCTION = f"arn:aws:lambda:us-east-1:{A}:function:victim"
ADMIN = admin_node(A)

# technique -> (actor kind, setup, target)
CASES: dict[str, tuple[str, Setup, str]] = {
    "iam-put-user-policy": ("user", nothing, ADMIN),
    "iam-attach-user-policy": ("user", nothing, ADMIN),
    "iam-put-role-policy": ("role", nothing, ADMIN),
    "iam-attach-role-policy": ("role", nothing, ADMIN),
    "iam-put-group-policy": ("user", in_group, ADMIN),
    "iam-attach-group-policy": ("user", in_group, ADMIN),
    "iam-add-user-to-group": ("user", admin_group, ADMIN),
    "iam-create-policy-version": ("user", attached(1), ADMIN),
    "iam-set-default-policy-version": ("user", attached(2), ADMIN),
    "iam-create-access-key": ("user", other_user(), VICTIM_USER),
    "iam-create-login-profile": ("user", other_user(), VICTIM_USER),
    "iam-update-login-profile": ("user", other_user(password_enabled=True), VICTIM_USER),
    "iam-update-assume-role-policy": ("user", target_role(), VICTIM_ROLE),
    "iam-modify-assumable-role": ("user", assumable, ADMIN),
    "passrole-ec2": ("user", target_role(profile=True), VICTIM_ROLE),
    "passrole-lambda-invoke": ("user", target_role("lambda.amazonaws.com"), VICTIM_ROLE),
    "passrole-lambda-permission": ("user", target_role("lambda.amazonaws.com"), VICTIM_ROLE),
    "passrole-lambda-event": ("user", target_role("lambda.amazonaws.com"), VICTIM_ROLE),
    "passrole-ecs": ("user", target_role("ecs-tasks.amazonaws.com"), VICTIM_ROLE),
    "passrole-glue-job": ("user", target_role("glue.amazonaws.com"), VICTIM_ROLE),
    "passrole-cloudformation": ("user", target_role("cloudformation.amazonaws.com"), VICTIM_ROLE),
    "passrole-codebuild": ("user", target_role("codebuild.amazonaws.com"), VICTIM_ROLE),
    "passrole-sagemaker": ("user", target_role("sagemaker.amazonaws.com"), VICTIM_ROLE),
    "passrole-states": ("user", target_role("states.amazonaws.com"), VICTIM_ROLE),
    "iam-update-saml-provider": ("user", saml_role, VICTIM_ROLE),
    "passrole-ec2-spot": ("user", target_role(profile=True), VICTIM_ROLE),
    "passrole-autoscaling": ("user", target_role(profile=True), VICTIM_ROLE),
    "passrole-glue-session": ("user", target_role("glue.amazonaws.com"), VICTIM_ROLE),
    "passrole-sagemaker-training": ("user", target_role("sagemaker.amazonaws.com"), VICTIM_ROLE),
    "cloudformation-update-stack": ("user", holder("cloudformation.amazonaws.com"), VICTIM_ROLE),
    "cloudformation-change-set": ("user", holder("cloudformation.amazonaws.com"), VICTIM_ROLE),
    "codebuild-start-build": ("user", holder("codebuild.amazonaws.com"), VICTIM_ROLE),
    "codebuild-update-project": ("user", holder("codebuild.amazonaws.com"), VICTIM_ROLE),
    "ec2-instance-connect": ("user", instance, VICTIM_INSTANCE),
    "s3-put-bucket-policy": ("user", bucket, "arn:aws:s3:::victim"),
    "secretsmanager-put-resource-policy": ("user", secret, VICTIM_SECRET),
    "kms-put-key-policy": ("user", readable_but_for_the_key, "arn:aws:s3:::victim"),
    "ssm-send-command": ("user", instance, VICTIM_INSTANCE),
    "ssm-start-session": ("user", instance, VICTIM_INSTANCE),
    "ec2-user-data": ("user", instance, VICTIM_INSTANCE),
    "lambda-update-code": ("user", function, VICTIM_FUNCTION),
    "lambda-update-configuration": ("user", function, VICTIM_FUNCTION),
}


def build(
    kind: str, setup: Setup, permissions: list[str], extra: list[dict[str, Any]] | None = None, **config: Any
) -> dict[str, Edge]:
    b = SnapshotBuilder(NOW)
    b.account(A)
    options = {**setup(b), **config}
    statements = [allow(permissions)] if permissions else []
    options["inline"] = {"p": policy(*statements, *(extra or []))}
    if kind == "user":
        b.user("actor", **options)
    else:
        b.role("actor", **options)
    graph = GraphBuilder(b.snapshot).build()
    actor = USER if kind == "user" else ROLE
    return {e.technique: e for e in graph.outgoing(actor) if e.traversable and e.technique}


def concrete(technique_permissions: tuple[str, ...]) -> list[str]:
    return [p.split(" or ")[0] for p in technique_permissions]


def test_catalogue_size_and_coverage() -> None:
    assert len(TECHNIQUES) >= 15
    assert {t.id for t in TECHNIQUES} == set(CASES)


@pytest.mark.parametrize("technique", TECHNIQUES, ids=lambda t: t.id)
def test_technique(technique: Any) -> None:
    kind, setup, target = CASES[technique.id]
    needed = concrete(technique.permissions)
    edge = build(kind, setup, needed).get(technique.id)
    assert edge is not None and edge.target == target
    assert edge.evidence and edge.prerequisites and edge.fixes
    uncertain = technique.assumption or technique.id == "iam-set-default-policy-version"
    expected = Assurance.CONDITIONAL if uncertain else Assurance.VALIDATED
    assert not technique.assumption or technique.assumption in edge.conditions
    assert edge.assurance is expected
    for missing in needed:
        remaining = [p for p in needed if p != missing]
        assert technique.id not in build(kind, setup, remaining), f"found without {missing}"
        # An explicit deny of any single permission also removes it.
        assert technique.id not in build(kind, setup, needed, [deny(missing)]), (
            f"found despite deny of {missing}"
        )


@pytest.mark.parametrize(
    ("technique", "setup"),
    [
        ("passrole-ec2", target_role(profile=False)),  # no instance profile
        ("passrole-ec2", target_role("lambda.amazonaws.com", profile=True)),  # role does not trust EC2
        ("passrole-lambda-invoke", target_role("ec2.amazonaws.com")),
        ("iam-create-access-key", other_user(access_keys=[{"status": "Active"}, {"status": "Inactive"}])),
        ("iam-create-login-profile", other_user(password_enabled=True)),
        ("iam-update-login-profile", other_user(password_enabled=False)),
        ("iam-set-default-policy-version", attached(1)),
        ("iam-put-group-policy", nothing),  # not a member of any group
        ("iam-add-user-to-group", lambda b: b.group("readers") and {}),  # no privileged group
        ("ssm-send-command", lambda b: b.instance("victim", "s", [], ssm_managed=False) and {}),
        ("iam-modify-assumable-role", target_role()),  # cannot assume the role
        ("passrole-autoscaling", target_role(profile=False)),
        ("cloudformation-update-stack", lambda b: b.stack("plain") and {}),  # acts as whoever updates it
        ("cloudformation-update-stack", target_role("cloudformation.amazonaws.com")),  # there is no stack
        ("codebuild-start-build", target_role("codebuild.amazonaws.com")),  # there is no project
        ("iam-update-saml-provider", target_role()),
        ("ec2-instance-connect", lambda b: b.instance("victim", "s", [], state="stopped") and {}),
        ("kms-put-key-policy", bucket),  # not encrypted with a key of the account
    ],
)
def test_unmet_prerequisite(technique: str, setup: Setup) -> None:
    permissions = next(concrete(t.permissions) for t in TECHNIQUES if t.id == technique)
    assert technique not in build("user", setup, permissions)


def test_pass_role_limited_to_another_service() -> None:
    condition = {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
    extra = [allow("iam:PassRole", Condition=condition)]
    actions = ["lambda:CreateFunction", "lambda:InvokeFunction"]
    assert "passrole-lambda-invoke" not in build("user", target_role("lambda.amazonaws.com"), actions, extra)


def test_mfa_makes_a_password_change_conditional() -> None:
    edges = build("user", other_user(password_enabled=True, mfa_devices=1), ["iam:UpdateLoginProfile"])
    assert edges["iam-update-login-profile"].assurance is Assurance.CONDITIONAL
    assert "second factor" in edges["iam-update-login-profile"].conditions[0]


def test_attach_limited_to_harmless_policies() -> None:
    """A condition on iam:PolicyARN that excludes AdministratorAccess blocks the escalation."""
    condition = {"ArnEquals": {"iam:PolicyARN": "arn:aws:iam::aws:policy/ReadOnlyAccess"}}
    assert "iam-attach-user-policy" not in build(
        "user", nothing, [], [allow("iam:AttachUserPolicy", Condition=condition)]
    )


def test_boundary_blocks_self_escalation_unless_it_can_be_removed() -> None:
    def bounded(actions: list[str]) -> Setup:
        return lambda b: {"boundary": b.managed_policy("limit", policy(allow(actions)))}

    permissions = ["iam:PutUserPolicy", "iam:DeleteUserPermissionsBoundary"]
    assert "iam-put-user-policy" not in build("user", bounded(["iam:PutUserPolicy", "s3:*"]), permissions)
    edge = build("user", bounded(["iam:PutUserPolicy", "iam:DeleteUserPermissionsBoundary"]), permissions)[
        "iam-put-user-policy"
    ]
    assert any("DeleteUserPermissionsBoundary" in e.text for e in edge.evidence)


def test_administrators_are_reported_once() -> None:
    b = SnapshotBuilder(NOW)
    b.account(A)
    b.user("actor", inline={"all": ALLOW_ALL})
    b.role("victim", trust({"AWS": b.arn("iam", "root")}))
    b.secret("s")
    edges = GraphBuilder(b.snapshot).build().outgoing(USER)
    assert [e.type for e in edges] == [EdgeType.HAS_ADMIN]


# -- resource policies


GRANT = ["s3:PutBucketPolicy"]


def test_a_reader_gains_nothing_from_the_bucket_policy() -> None:
    assert "s3-put-bucket-policy" not in build("user", bucket, [*GRANT, "s3:GetObject"])


@pytest.mark.parametrize("denied", ["s3:GetObject", "s3:PutBucketPolicy"])
def test_a_deny_of_the_caller_survives_a_new_bucket_policy(denied: str) -> None:
    assert "s3-put-bucket-policy" not in build("user", bucket, GRANT, [deny(denied)])


def test_a_new_bucket_policy_replaces_a_deny_in_the_old_one() -> None:
    old = policy(
        {"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::victim/*"}
    )
    edges = build("user", lambda b: b.bucket("victim", policy=old) and {}, [*GRANT, "s3:GetObject"])
    assert edges["s3-put-bucket-policy"].assurance is Assurance.VALIDATED


def test_control_policy_and_role_boundary_limit_a_new_bucket_policy() -> None:
    def graph(kind: str, scp: bool, boundary: bool) -> set[str]:
        b = SnapshotBuilder(NOW)
        limit = {"root": [("no-read", policy(deny("s3:GetObject")))], "account": []}
        b.account(A, org_id="o-1", scps=limit if scp else None)
        b.bucket("victim")
        bound = b.managed_policy("limit", policy(allow(GRANT))) if boundary else None
        inline = {"p": policy(allow(GRANT))}
        actor = b.user("actor", inline=inline, boundary=bound) if kind == "user" else b.role(
            "actor", trust({"Service": "ec2.amazonaws.com"}), inline=inline, boundary=bound
        )  # fmt: skip
        return {e.technique for e in GraphBuilder(b.snapshot).build().outgoing(actor)}

    assert "s3-put-bucket-policy" in graph("role", False, False)
    assert "s3-put-bucket-policy" not in graph("role", True, False)
    # The boundary of a role limits what a policy naming the role grants to its sessions.
    assert "s3-put-bucket-policy" not in graph("role", False, True)


def test_an_encrypted_bucket_needs_its_key_as_well() -> None:
    def encrypted(b: SnapshotBuilder) -> dict[str, Any]:
        b.bucket("victim", encryption={"algorithm": "aws:kms", "kms_key_arn": b.key("victim")})
        return {}

    assert not build("user", encrypted, GRANT)
    assert not build("user", encrypted, ["kms:PutKeyPolicy"])
    edge = build("user", encrypted, [*GRANT, "kms:PutKeyPolicy"])["s3-put-bucket-policy"]
    assert any("kms:PutKeyPolicy" in e.text for e in edge.evidence)


def test_a_bucket_of_another_account_cannot_be_rewritten() -> None:
    b = SnapshotBuilder(NOW)
    b.account("222222222222")
    b.bucket("victim")
    b.account(A)
    b.user("actor", inline={"p": policy(allow(GRANT))})
    assert not GraphBuilder(b.snapshot).build().outgoing(USER)


# -- stacks and build projects

UPDATE = "cloudformation:UpdateStack"


def with_role(listed: bool = True, gap: bool = False, stack: bool = False, on: str = "*") -> list[Edge]:
    b = SnapshotBuilder(NOW)
    b.account(A, listed_types=("aws.cloudformation.stack",) if listed else ())
    role = b.role("victim", trust({"Service": "cloudformation.amazonaws.com"}))
    if stack:
        b.stack("app", role)
    if gap:
        b.gap("cloudformation", "DescribeStacks", "aws.cloudformation.stack")
    b.user("actor", inline={"p": policy(allow(UPDATE, on))})
    return [e for e in GraphBuilder(b.snapshot).build().outgoing(USER) if e.traversable]


def test_a_role_without_a_stack_is_out_of_reach_only_if_all_stacks_are_known() -> None:
    assert with_role() == []
    for unread in (with_role(listed=False), with_role(gap=True)):
        assert [e.assurance for e in unread] == [Assurance.CONDITIONAL]
        assert "stacks were not read" in unread[0].conditions[0]
    # A stack that was seen counts fully, whatever else is missing.
    assert [e.assurance for e in with_role(gap=True, stack=True)] == [Assurance.VALIDATED]


def test_permission_for_some_stacks() -> None:
    mine, other = (f"arn:aws:cloudformation:us-east-1:{A}:stack/{n}/*" for n in ("app", "other"))
    assert with_role(stack=True, on=mine)
    assert not with_role(stack=True, on=other)
    assert [e.assurance for e in with_role(listed=False, on=other)] == [Assurance.CONDITIONAL]


def test_the_fix_covers_every_stack_with_the_role() -> None:
    b = SnapshotBuilder(NOW)
    b.account(A)
    role = b.role("victim", trust({"Service": "cloudformation.amazonaws.com"}))
    for name in ("one", "two"):
        b.stack(name, role)
    b.user("actor", inline={"p": policy(allow(UPDATE))})
    (edge,) = GraphBuilder(b.snapshot).build().outgoing(USER)
    after = apply_fixes(b.snapshot, edge.fixes)
    assert not GraphBuilder(after).build().outgoing(USER)


# -- others


def test_instance_connect_names_the_missing_network_way() -> None:
    def reachable(b: SnapshotBuilder) -> dict[str, Any]:
        net = b.network("net")
        group = b.security_group("ssh", net["vpc"], ingress=[rule(22, "0.0.0.0/0")])
        b.instance("victim", net["public"], [group], public_ip="203.0.113.9")
        return {}

    permission = ["ec2-instance-connect:SendSSHPublicKey"]
    closed = build("user", instance, permission)["ec2-instance-connect"]
    opened = build("user", reachable, permission)["ec2-instance-connect"]
    assert closed.assurance is opened.assurance is Assurance.CONDITIONAL
    assert any("port 22" in c for c in closed.conditions)
    assert not any("port 22" in c for c in opened.conditions)


def test_a_cluster_of_ones_own_settles_the_container_task() -> None:
    needed = concrete(next(t.permissions for t in TECHNIQUES if t.id == "passrole-ecs"))
    role = target_role("ecs-tasks.amazonaws.com")
    assert (
        build("user", role, [*needed, "ecs:CreateCluster"])["passrole-ecs"].assurance is Assurance.VALIDATED
    )


def test_a_saml_provider_of_another_account_is_out_of_reach() -> None:
    def foreign(b: SnapshotBuilder) -> dict[str, Any]:
        b.role(
            "victim",
            trust({"Federated": "arn:aws:iam::222222222222:saml-provider/corp"}, "sts:AssumeRoleWithSAML"),
        )
        return {}

    assert "iam-update-saml-provider" not in build("user", foreign, ["iam:UpdateSAMLProvider"])


def test_what_is_not_covered_is_listed_and_not_in_the_catalogue() -> None:
    evaluated = {p for t in TECHNIQUES for p in concrete(t.permissions)}
    assert NOT_COVERED and all(permissions and reason for permissions, reason in NOT_COVERED)
    assert not {p.strip() for permissions, _ in NOT_COVERED for p in permissions.split(",")} & evaluated
