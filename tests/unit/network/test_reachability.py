from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from analyzers.iam.tri import Tri
from analyzers.model import SnapshotIndex
from analyzers.network import NetworkAnalyzer, Rect, instance_endpoints, load_balancer_endpoint
from collectors.authoring import OPEN_ACL, SnapshotBuilder, acl, rule

NOW = datetime(2026, 12, 1, tzinfo=UTC)
WEB = [rule(443, "0.0.0.0/0")]


def reach(
    ingress: list[dict[str, Any]],
    acls: list[dict[str, Any]] | None = None,
    public_ip: str | None = "198.51.100.10",
    subnet: str = "public",
    mutate: Any = None,
) -> Any:
    b = SnapshotBuilder(NOW)
    b.account("111111111111")
    net = b.network(acls=acls)
    group = b.security_group("web", net["vpc"], ingress)
    instance = b.instance("web", net[subnet], [group], public_ip=public_ip)
    if mutate:
        mutate(b)
    index = SnapshotIndex(b.snapshot)
    endpoints = instance_endpoints(index.assets[instance], public_only=True)
    return NetworkAnalyzer(index).from_internet(endpoints[0]) if endpoints else None


def drop(asset_type: str) -> Any:
    def mutate(b: SnapshotBuilder) -> None:
        b.snapshot.assets = [a for a in b.snapshot.assets if a.type != asset_type]

    return mutate


def edit(suffix: str, **config: Any) -> Any:
    def mutate(b: SnapshotBuilder) -> None:
        next(a for a in b.snapshot.assets if a.id.endswith(suffix)).config.update(config)

    return mutate


REPLIES = acl(100, "allow", egress=True)
CASES = [
    ("open web port", {"ingress": WEB}, Tri.TRUE, [(443, 443)]),
    ("no ingress rule", {"ingress": []}, Tri.FALSE, []),
    ("private source only", {"ingress": [rule(443, "10.0.0.0/8")]}, Tri.FALSE, []),
    ("single partner address", {"ingress": [rule(443, "203.0.113.7/32")]}, Tri.FALSE, []),
    ("internet split into two halves", {"ingress": [rule(22, "0.0.0.0/1", "128.0.0.0/1")]}, Tri.TRUE, [(22, 22)]),
    ("security group reference is not the internet", {"ingress": [rule(443, "sg-lb")]}, Tri.FALSE, []),
    ("udp rule does not open tcp", {"ingress": [rule(53, "0.0.0.0/0", protocol="udp")]}, Tri.FALSE, []),
    ("all traffic rule", {"ingress": [rule(None, "0.0.0.0/0")]}, Tri.TRUE, [(0, 65535)]),
    ("adjacent ranges merge", {"ingress": [rule((80, 90), "0.0.0.0/0"), rule((91, 99), "0.0.0.0/0")]}, Tri.TRUE, [(80, 99)]),
    ("private subnet uses the main route table", {"ingress": WEB, "subnet": "private"}, Tri.FALSE, []),
    ("nacl denies the port", {"ingress": WEB, "acls": [acl(90, "deny", ports=(443, 443)), *OPEN_ACL]}, Tri.FALSE, []),
    ("nacl deny after the allow is ignored", {"ingress": WEB, "acls": [*OPEN_ACL, acl(200, "deny", ports=(443, 443))]}, Tri.TRUE, [(443, 443)]),
    ("nacl allows another port only", {"ingress": WEB, "acls": [acl(100, "allow", ports=(80, 80)), REPLIES]}, Tri.FALSE, []),
    ("nacl blocks replies", {"ingress": WEB, "acls": [acl(100, "allow")]}, Tri.FALSE, []),
    ("nacl allows ephemeral replies", {"ingress": WEB, "acls": [acl(100, "allow"), acl(100, "allow", ports=(1024, 65535), egress=True)]}, Tri.TRUE, [(443, 443)]),
    ("nacl denies part of the port range", {"ingress": [rule((20, 30), "0.0.0.0/0")], "acls": [acl(50, "deny", ports=(22, 22)), *OPEN_ACL]}, Tri.TRUE, [(20, 21), (23, 30)]),
    ("nacl admits a small range only", {"ingress": WEB, "acls": [acl(100, "allow", "203.0.113.0/24"), REPLIES]}, Tri.FALSE, []),
    ("nacl entries are ordered by number, not position", {"ingress": WEB, "acls": [*OPEN_ACL, acl(10, "deny")]}, Tri.FALSE, []),
    ("blackhole route", {"ingress": WEB, "mutate": edit("rtb-a-public", routes=[{"destination": "0.0.0.0/0", "target": "igw-a", "state": "blackhole"}])}, Tri.FALSE, []),
    ("nat gateway is not a way in", {"ingress": WEB, "mutate": edit("rtb-a-public", routes=[{"destination": "0.0.0.0/0", "target": "nat-1", "state": "active"}])}, Tri.FALSE, []),
    ("gateway attached to another vpc", {"ingress": WEB, "mutate": edit("igw-a", vpc_ids=["vpc-z"])}, Tri.FALSE, []),
    ("more specific routes do not close the default route", {"ingress": WEB, "mutate": edit("rtb-a-public", routes=[{"destination": "0.0.0.0/0", "target": "igw-a", "state": "active"}, {"destination": "198.0.0.0/8", "target": "vgw-1", "state": "active"}])}, Tri.TRUE, [(443, 443)]),
    ("route table not readable", {"ingress": WEB, "mutate": drop("aws.ec2.route_table")}, Tri.UNKNOWN, [(443, 443)]),
    ("nacl not readable", {"ingress": WEB, "mutate": drop("aws.ec2.network_acl")}, Tri.UNKNOWN, [(443, 443)]),
    ("security group not readable", {"ingress": WEB, "mutate": drop("aws.ec2.security_group")}, Tri.UNKNOWN, [(0, 65535)]),
    ("unreadable group does not excuse a closed nacl", {"ingress": WEB, "acls": [acl(10, "deny")], "mutate": drop("aws.ec2.security_group")}, Tri.FALSE, []),
]  # fmt: skip


@pytest.mark.parametrize(("name", "kwargs", "state", "ports"), CASES, ids=[c[0] for c in CASES])
def test_from_internet(name: str, kwargs: dict[str, Any], state: Tri, ports: list[tuple[int, int]]) -> None:
    result = reach(**kwargs)
    assert (result.state, result.ports) == (state, ports)
    assert bool(result.requirements) == (state is Tri.UNKNOWN)
    assert bool(result.blocked_by) == (state is Tri.FALSE)


def test_instance_without_public_address_has_no_public_endpoint() -> None:
    assert reach(WEB, public_ip=None) is None


def test_ipv6_is_evaluated_separately() -> None:
    def add_ipv6(b: SnapshotBuilder) -> None:
        nic = next(a for a in b.snapshot.assets if a.type == "aws.ec2.instance").config["network_interfaces"][
            0
        ]
        nic.update(public_ip=None, ipv6="2600:1f18::10")

    v6_route = edit(
        "rtb-a-public", routes=[{"destination_ipv6": "::/0", "target": "igw-a", "state": "active"}]
    )
    v6_acl = [acl(100, "allow", "::/0"), acl(100, "allow", "::/0", egress=True)]

    def both(b: SnapshotBuilder) -> None:
        add_ipv6(b)
        v6_route(b)

    assert reach([rule(443, "::/0")], acls=v6_acl, mutate=both).state is Tri.TRUE
    assert reach([rule(443, "0.0.0.0/0")], acls=v6_acl, mutate=both).state is Tri.FALSE
    assert reach([rule(443, "::/0")], mutate=both).state is Tri.FALSE  # default ACL here is IPv4 only


def lateral(
    ingress: list[dict[str, Any]],
    egress: list[dict[str, Any]] | None = None,
    acls: Any = None,
    target: str = "private",
) -> Tri:
    b = SnapshotBuilder(NOW)
    b.account("111111111111")
    net = b.network(acls=acls)
    app = b.security_group("app", net["vpc"], [], egress)
    db = b.security_group("db", net["vpc"], ingress)
    first = b.instance("app", net["public"], [app], private_ip="10.0.1.10")
    second = b.instance(
        "db", net[target], [db], private_ip="10.0.2.20" if target == "private" else "10.0.1.20"
    )
    index = SnapshotIndex(b.snapshot)
    return (
        NetworkAnalyzer(index)
        .between(instance_endpoints(index.assets[first])[0], instance_endpoints(index.assets[second])[0])
        .state
    )


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"ingress": [rule(5432, "sg-app")]}, Tri.TRUE),
        ({"ingress": [rule(5432, "10.0.1.0/24")]}, Tri.TRUE),
        ({"ingress": [rule(5432, "10.0.9.0/24")]}, Tri.FALSE),
        ({"ingress": [rule(5432, "sg-other")]}, Tri.FALSE),
        ({"ingress": [rule(5432, "sg-app")], "egress": []}, Tri.FALSE),
        ({"ingress": [rule(5432, "sg-app")], "egress": [rule(443, "0.0.0.0/0")]}, Tri.FALSE),
        ({"ingress": [rule(5432, "sg-app")], "egress": [rule(5432, "sg-db")]}, Tri.TRUE),
        (
            {"ingress": [rule(5432, "sg-app")], "acls": [acl(10, "deny", ports=(5432, 5432)), *OPEN_ACL]},
            Tri.FALSE,
        ),
        # NACLs do not apply inside one subnet
        ({"ingress": [rule(5432, "sg-app")], "acls": [acl(10, "deny")], "target": "public"}, Tri.TRUE),
    ],
)
def test_lateral_movement(kwargs: dict[str, Any], expected: Tri) -> None:
    assert lateral(**kwargs) is expected


def test_load_balancer_only_exposes_its_listeners() -> None:
    b = SnapshotBuilder(NOW)
    b.account("111111111111")
    net = b.network()
    group = b.security_group("lb", net["vpc"], [rule(None, "0.0.0.0/0")])
    balancer = b.load_balancer("lb", [net["public"]], [group], [443], [])
    index = SnapshotIndex(b.snapshot)
    result = NetworkAnalyzer(index).from_internet(load_balancer_endpoint(index.assets[balancer]))
    assert (result.state, result.ports) == (Tri.TRUE, [(443, 443)])


def test_rect_subtraction_partitions_the_rectangle() -> None:
    whole, hole = Rect((0, 9), (0, 9)), Rect((3, 5), (4, 6))
    pieces = whole.subtract(hole)
    cells = [
        (s, p)
        for r in pieces
        for s in range(r.src[0], r.src[1] + 1)
        for p in range(r.ports[0], r.ports[1] + 1)
    ]
    assert len(cells) == len(set(cells)) == 100 - 9
