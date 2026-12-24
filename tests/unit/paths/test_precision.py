"""Situations where a coarser model would report a path that AWS refuses, or miss a real one."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from attack_paths.builder import INTERNET, GraphBuilder, admin_node, endpoint_node
from attack_paths.graph import Assurance, Edge, EdgeType, Graph
from collectors.authoring import OPEN_ACL, SnapshotBuilder, acl, allow, deny, policy, rule, trust

NOW = datetime(2026, 12, 1, tzinfo=UTC)
A, PARTNER = "111111111111", "999999999999"
V, C = Assurance.VALIDATED, Assurance.CONDITIONAL


def account(**options: Any) -> SnapshotBuilder:
    b = SnapshotBuilder(NOW)
    b.account(A, **options)
    return b


def build(b: SnapshotBuilder) -> Graph:
    return GraphBuilder(b.snapshot).build()


def between(graph: Graph, source: str, target: str) -> list[Edge]:
    return [e for e in graph.edges.values() if (e.source, e.target) == (source, target)]


# -- public ACLs ------------------------------------------------------------------

BUCKET = "arn:aws:s3:::x"
DENY_ALL = policy(deny("s3:*", f"{BUCKET}/*", Principal="*"))
DENY_ELSEWHERE = policy(
    deny("s3:*", f"{BUCKET}/*", Principal="*", Condition={"NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"}})
)
DENY_PLAIN_HTTP = policy(
    deny("s3:*", f"{BUCKET}/*", Principal="*", Condition={"Bool": {"aws:SecureTransport": "false"}})
)
PERIMETER = policy(
    deny("s3:*", Principal="*", Condition={"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-1"}})
)


@pytest.mark.parametrize(
    ("bucket_policy", "rcps", "expected"),
    [
        (None, None, V),
        (DENY_PLAIN_HTTP, None, V),
        (DENY_ELSEWHERE, None, C),
        (DENY_ALL, None, "explicit_deny"),
        (None, {"root": [("perimeter", PERIMETER)]}, "rcp"),
        ("unreadable", None, C),
    ],
)
def test_deny_overrides_a_public_acl(bucket_policy: Any, rcps: Any, expected: Any) -> None:
    b = account(org_id="o-1", rcps=rcps)
    unreadable = bucket_policy == "unreadable"
    bucket = b.bucket(
        "x", policy=bucket_policy, object_ownership="ObjectWriter", public_access_block=None,
        acl_grants=[{"grantee": "AllUsers", "permission": "WRITE"}],
        unknown={"policy": "s3:GetBucketPolicy failed (AccessDenied)"} if unreadable else None,
    )  # fmt: skip
    graph = build(b)
    edges = between(graph, INTERNET, bucket)
    if isinstance(expected, Assurance):
        assert {e.assurance for e in edges if e.type is EdgeType.CAN_WRITE} == {expected}
    else:
        assert not edges
        assert [s.control for s in graph.blocked if s.target == bucket] == [expected]


# -- Network Load Balancers ---------------------------------------------------------


@pytest.mark.parametrize(
    ("ingress", "acls", "balancer_groups", "expected"),
    [
        ([rule(8080, "0.0.0.0/0")], None, [], V),  # admits the balancer's address and the client's
        ([rule(8080, "sg-lb")], None, ["sg-lb"], V),  # the reference holds for forwarded clients too
        ([rule(8080, "10.0.0.0/16")], None, [], C),  # only if clients do not keep their address
        ([rule(8080, "192.0.2.0/24")], None, [], None),
        ([rule(22, "0.0.0.0/0")], None, [], None),  # open, but not on the target port
        # The subnet's ACL admits the VPC only, which stops clients that keep their address
        (
            [rule(8080, "0.0.0.0/0")],
            [acl(10, "allow", "10.0.0.0/16"), acl(10, "allow", egress=True)],
            [],
            C,
        ),
        ([rule(8080, "0.0.0.0/0")], [acl(10, "deny", ports=(8080, 8080)), *OPEN_ACL], [], None),
    ],
)
def test_target_behind_a_network_load_balancer(
    ingress: Any, acls: Any, balancer_groups: list[str], expected: Assurance | None
) -> None:
    b = account()
    net = b.network()
    if acls:
        b.asset("aws.ec2.network_acl", b.arn("ec2", "network-acl/acl-target"), name="acl-target", vpc_id=net["vpc"],
                is_default=False, subnet_ids=[net["private"]], entries=acls)  # fmt: skip
        b.find(b.arn("ec2", "network-acl/acl-a")).config["subnet_ids"] = [net["public"]]
    b.security_group("lb", net["vpc"], [rule(80, "0.0.0.0/0")])
    target = b.instance(
        "t", net["private"], [b.security_group("t", net["vpc"], ingress)], private_ip="10.0.2.9"
    )
    balancer = b.load_balancer(
        "nlb", [net["public"]], balancer_groups, [80], [(target, 8080)], lb_type="network"
    )
    graph = build(b)
    assert between(graph, INTERNET, endpoint_node(balancer))
    edges = between(graph, endpoint_node(balancer), endpoint_node(target))
    assert [e.assurance for e in edges] == ([expected] if expected else [])
    if expected is C:
        assert any("client IP preservation" in c for e in edges for c in e.conditions)


def test_udp_listener_is_not_tcp_reach() -> None:
    b = account()
    net = b.network()
    listeners = [{"port": 53, "protocol": "UDP", "redirect_https": False, "ssl_policy": None}]
    balancer = b.load_balancer("dns", [net["public"]], [], [], [], lb_type="network", listeners=listeners)
    assert not between(build(b), INTERNET, endpoint_node(balancer))


def test_every_target_port_is_a_way_of_its_own() -> None:
    b = account()
    net = b.network()
    lb = b.security_group("lb", net["vpc"], [rule(80, "0.0.0.0/0")])
    group = b.security_group("t", net["vpc"], [rule(8080, lb), rule(9090, lb)])
    target = b.instance("t", net["private"], [group], private_ip="10.0.2.9")
    balancer = b.load_balancer("alb", [net["public"]], [lb], [80], [(target, 8080), (target, 9090)])
    edges = between(build(b), endpoint_node(balancer), endpoint_node(target))
    assert sorted(e.summary.rsplit(" ", 1)[-1] for e in edges) == ["8080", "9090"]
    assert len({f.id for e in edges for f in e.fixes}) == 2


# -- permissions ----------------------------------------------------------------------


def test_pass_role_limited_to_an_associated_resource_is_conditional() -> None:
    """The caller chooses that resource, so configuration alone cannot decide the condition."""
    b = account()
    only_for = {"ArnLike": {"iam:AssociatedResourceArn": f"arn:aws:ec2:us-east-1:{A}:instance/*"}}
    grants = policy(allow("iam:PassRole", Condition=only_for), allow("ec2:RunInstances"))
    user = b.user("u", inline={"p": grants})
    role = b.role("web", profile=True)
    edges = [e for e in between(build(b), user, role) if e.technique == "passrole-ec2"]
    assert [e.assurance for e in edges] == [C]
    assert "iam:AssociatedResourceArn" in edges[0].conditions[0]


def test_second_way_to_change_an_assumable_role_is_tried_when_the_first_fails() -> None:
    b = account()
    harmless = {"ArnEquals": {"iam:PolicyARN": "arn:aws:iam::aws:policy/ReadOnlyAccess"}}
    grants = policy(allow("iam:AttachRolePolicy", Condition=harmless), allow("iam:PutRolePolicy"))
    user = b.user("u", inline={"p": grants})
    b.role("app", trust({"AWS": user}))
    techniques = {e.technique for e in between(build(b), user, admin_node(A))}
    assert techniques == {"iam-modify-assumable-role"}


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        ([allow("s3:GetObject", f"{BUCKET}/*"), deny("s3:*", NotResource=f"{BUCKET}/public/*")], True),
        ([allow("s3:GetObject", f"{BUCKET}/*"), deny("s3:*", NotResource="arn:aws:s3:::other/*")], False),
        ([{"Effect": "Allow", "NotAction": "iam:*", "Resource": f"{BUCKET}/reports/*"}], True),
        ([{"Effect": "Allow", "NotAction": "s3:Get*", "Resource": f"{BUCKET}/reports/*"}], False),
    ],
)
def test_access_limited_by_negated_elements(statements: list[dict[str, Any]], expected: bool) -> None:
    for statement in statements:
        if "NotResource" in statement:
            statement.pop("Resource", None)
    b = account()
    user = b.user("u", inline={"p": policy(*statements)})
    bucket = b.bucket("x")
    edges = between(build(b), user, bucket)
    assert (EdgeType.CAN_READ in {e.type for e in edges}) is expected


def test_strongest_of_several_trusts_of_one_account_counts() -> None:
    b = account()
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    first = trust({"AWS": f"arn:aws:iam::{PARTNER}:user/a"}, Condition=mfa)["Statement"][0]
    second = trust({"AWS": f"arn:aws:iam::{PARTNER}:user/b"})["Statement"][0]
    role = b.role("partner", policy(first, second))
    assert [e.assurance for e in between(build(b), f"external:{PARTNER}", role)] == [V]
