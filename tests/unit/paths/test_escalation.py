"""Each catalogued technique: found when all permissions exist, absent when any one is missing."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from attack_paths.builder import GraphBuilder, admin_node
from attack_paths.escalation import TECHNIQUES
from attack_paths.graph import Assurance, Edge, EdgeType
from collectors.authoring import ALLOW_ALL, SnapshotBuilder, allow, deny, policy, trust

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


VICTIM_USER, VICTIM_ROLE = f"arn:aws:iam::{A}:user/victim", f"arn:aws:iam::{A}:role/victim"
VICTIM_INSTANCE = f"arn:aws:ec2:us-east-1:{A}:instance/i-victim"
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
    expected = (
        Assurance.CONDITIONAL if technique.id == "iam-set-default-policy-version" else Assurance.VALIDATED
    )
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
