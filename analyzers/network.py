"""TCP reachability computed from route tables, gateways, addresses, security groups and NACLs.

Traffic is modelled as rectangles in (source address, destination port) space and every
control is applied to them exactly, so split CIDRs, port ranges and NACL rule order behave
as they do in AWS. A missing input (for example a security group that could not be read)
makes the result UNKNOWN and names the missing input; it never counts as open or closed.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cache, lru_cache
from itertools import pairwise
from typing import Any

from analyzers.iam.tri import Tri
from analyzers.model import Asset, SnapshotIndex

ALL_PORTS = (0, 65535)
# A source set at least this large counts as "the internet" (a /8 in IPv4, a /16 in IPv6).
BROAD = {4: 2**24, 6: 2**112}

_NOT_PUBLIC = {
    4: ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/3"],
    6: ["::/3", "4000::/2", "8000::/1"],
}  # fmt: skip


@dataclass(frozen=True)
class Rect:
    """Sources ``src[0]..src[1]`` may reach ports ``ports[0]..ports[1]``."""

    src: tuple[int, int]
    ports: tuple[int, int]

    def intersect(self, other: Rect) -> Rect | None:
        src = (max(self.src[0], other.src[0]), min(self.src[1], other.src[1]))
        ports = (max(self.ports[0], other.ports[0]), min(self.ports[1], other.ports[1]))
        return Rect(src, ports) if src[0] <= src[1] and ports[0] <= ports[1] else None

    def subtract(self, other: Rect) -> list[Rect]:
        hit = self.intersect(other)
        if hit is None:
            return [self]
        out: list[Rect] = []
        if self.src[0] < hit.src[0]:
            out.append(Rect((self.src[0], hit.src[0] - 1), self.ports))
        if hit.src[1] < self.src[1]:
            out.append(Rect((hit.src[1] + 1, self.src[1]), self.ports))
        if self.ports[0] < hit.ports[0]:
            out.append(Rect(hit.src, (self.ports[0], hit.ports[0] - 1)))
        if hit.ports[1] < self.ports[1]:
            out.append(Rect(hit.src, (hit.ports[1] + 1, self.ports[1])))
        return out


@lru_cache(maxsize=50_000)
def cidr_range(cidr: str) -> tuple[int, int, int]:
    """(version, first address, last address)"""
    network = ipaddress.ip_network(cidr, strict=False)
    return network.version, int(network.network_address), int(network.broadcast_address)


def _everything(version: int) -> tuple[int, int]:
    return 0, 2 ** (32 if version == 4 else 128) - 1


@cache
def public_sources(version: int) -> tuple[Rect, ...]:
    space = [Rect(_everything(version), ALL_PORTS)]
    for cidr in _NOT_PUBLIC[version]:
        _, low, high = cidr_range(cidr)
        space = [piece for rect in space for piece in rect.subtract(Rect((low, high), ALL_PORTS))]
    return tuple(space)


def _first_match(traffic: list[Rect], rules: Iterable[tuple[Rect, bool]]) -> list[Rect]:
    """Apply ordered allow/deny rules; the first matching rule decides, the default is deny."""
    allowed: list[Rect] = []
    remaining = traffic
    for rule, allow in rules:
        next_remaining: list[Rect] = []
        for rect in remaining:
            if allow and (hit := rect.intersect(rule)):
                allowed.append(hit)
            next_remaining.extend(rect.subtract(rule))
        remaining = next_remaining
    return allowed


def _ports(rule: dict[str, Any]) -> tuple[int, int] | None:
    """Port range of a rule if it covers TCP."""
    protocol = str(rule.get("protocol", "-1")).lower()
    if protocol == "-1":
        return ALL_PORTS
    if protocol not in ("tcp", "6"):
        return None
    low, high = rule.get("from_port"), rule.get("to_port")
    return (0 if low in (None, -1) else int(low), 65535 if high in (None, -1) else int(high))


def merge_ports(rects: Iterable[Rect]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for low, high in sorted({r.ports for r in rects}):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


def format_ports(ports: Iterable[tuple[int, int]]) -> str:
    parts = [
        "all TCP ports" if p == ALL_PORTS else str(p[0]) if p[0] == p[1] else f"{p[0]}-{p[1]}" for p in ports
    ]
    return ", ".join(parts) or "none"


@dataclass(frozen=True)
class Endpoint:
    """Something with addresses in subnets: a network interface, load balancer or database."""

    asset_id: str
    subnet_ids: tuple[str, ...]
    security_groups: tuple[str, ...]
    addresses: tuple[str, ...] = ()  # private addresses; empty means anywhere in its subnets
    versions: tuple[int, ...] = (4,)  # address families with a public address
    ports: tuple[tuple[int, int], ...] = (ALL_PORTS,)
    no_security_groups: bool = False  # Network Load Balancers may have none


@dataclass
class Reach:
    state: Tri
    ports: list[tuple[int, int]] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    requirements: list[str] = field(default_factory=list)
    blocked_by: str = ""
    rules: list[dict[str, Any]] = field(default_factory=list)  # security group rules that open the way


class NetworkAnalyzer:
    def __init__(self, index: SnapshotIndex) -> None:
        self.index = index
        self._route_by_subnet: dict[str, Asset] = {}
        self._main_route: dict[str, Asset] = {}
        self._nacl_by_subnet: dict[str, Asset] = {}
        self._default_nacl: dict[str, Asset] = {}
        self._opened: dict[
            tuple[tuple[str, ...], str, int, tuple[str, ...]],
            tuple[list[tuple[Rect, dict[str, Any]]], list[str]],
        ] = {}
        for table in index.of_type("aws.ec2.route_table"):
            if table.get("main"):
                self._main_route[table.config["vpc_id"]] = table
            for subnet_id in table.get("subnet_ids", []):
                self._route_by_subnet[subnet_id] = table
        for nacl in index.of_type("aws.ec2.network_acl"):
            if nacl.get("is_default"):
                self._default_nacl[nacl.config["vpc_id"]] = nacl
            for subnet_id in nacl.get("subnet_ids", []):
                self._nacl_by_subnet[subnet_id] = nacl

    # -- lookups ----------------------------------------------------------------

    def subnet(self, subnet_id: str) -> Asset | None:
        return self.index.short("aws.ec2.subnet", subnet_id)

    def route_table(self, subnet_id: str) -> Asset | None:
        """The subnet's own table, or the VPC's main table when none is associated."""
        if table := self._route_by_subnet.get(subnet_id):
            return table
        subnet = self.subnet(subnet_id)
        return self._main_route.get(subnet.config["vpc_id"]) if subnet else None

    def nacl(self, subnet_id: str) -> Asset | None:
        if nacl := self._nacl_by_subnet.get(subnet_id):
            return nacl
        subnet = self.subnet(subnet_id)
        return self._default_nacl.get(subnet.config["vpc_id"]) if subnet else None

    def internet_routed(self, subnet_id: str, version: int = 4) -> tuple[Tri, list[Rect], str]:
        """Address ranges whose return traffic leaves through an attached internet gateway."""
        table = self.route_table(subnet_id)
        subnet = self.subnet(subnet_id)
        if table is None or subnet is None:
            return Tri.UNKNOWN, [], f"route table of {subnet_id} could not be read"
        key = "destination" if version == 4 else "destination_ipv6"
        routes = []
        for route in table.get("routes", []):
            if not route.get(key):
                continue
            family, low, high = cidr_range(route[key])
            if family == version:
                target = str(route.get("target", ""))
                live = target.startswith("igw-") and route.get("state", "active") == "active"
                routes.append(
                    (high - low, Rect((low, high), ALL_PORTS), live and self._attached(target, subnet))
                )
        routes.sort(key=lambda r: r[0])  # longest prefix first
        ranges = _first_match([Rect(_everything(version), ALL_PORTS)], [(r[1], r[2]) for r in routes])
        return Tri.of(bool(ranges)), ranges, f"route table {table.name or table.id}"

    def _attached(self, gateway_id: str, subnet: Asset) -> bool:
        gateway = self.index.short("aws.ec2.internet_gateway", gateway_id)
        # A route to a gateway is only active while the gateway is attached, so an unread
        # gateway with an active route is taken as attached.
        return gateway is None or subnet.config["vpc_id"] in gateway.get("vpc_ids", [])

    def _nacl_filter(self, traffic: list[Rect], nacl: Asset, egress: bool, version: int) -> list[Rect]:
        rules = []
        for entry in sorted(nacl.get("entries", []), key=lambda e: int(e["rule"])):
            cidr = entry.get("cidr") if version == 4 else entry.get("ipv6_cidr")
            ports = _ports(entry)
            if bool(entry["egress"]) != egress or not cidr or ports is None:
                continue
            _, low, high = cidr_range(cidr)
            rules.append((Rect((low, high), ports), entry["action"] == "allow"))
        return _first_match(traffic, rules)

    def _sg_rects(
        self, group_ids: Iterable[str], direction: str, version: int, peer_groups: Iterable[str] = ()
    ) -> tuple[list[tuple[Rect, dict[str, Any]]], list[str]]:
        """Rectangles opened by the rules, with the rule that opens each, and unreadable groups.

        Many instances share their groups, so the answer is remembered; callers only read it."""
        group_ids, peer_groups = tuple(group_ids), tuple(peer_groups)
        key = (group_ids, direction, version, peer_groups)
        if key not in self._opened:
            self._opened[key] = self._work_out_rects(group_ids, direction, version, peer_groups)
        return self._opened[key]

    def _work_out_rects(
        self, group_ids: tuple[str, ...], direction: str, version: int, peer_groups: tuple[str, ...]
    ) -> tuple[list[tuple[Rect, dict[str, Any]]], list[str]]:
        opened: list[tuple[Rect, dict[str, Any]]] = []
        missing: list[str] = []
        peers = set(peer_groups)
        for group_id in group_ids:
            group = self.index.short("aws.ec2.security_group", group_id)
            if group is None or group.is_unknown(direction):
                missing.append(group_id)
                continue
            for position, rule in enumerate(group.get(direction, [])):
                ports = _ports(rule)
                if ports is None:
                    continue
                source = {
                    "security_group": group.id,
                    "name": group.name,
                    "rule": position,
                    "ports": list(ports),
                }
                for cidr in rule.get("cidrs" if version == 4 else "ipv6_cidrs", []):
                    _, low, high = cidr_range(cidr)
                    opened.append((Rect((low, high), ports), {**source, "peer": cidr}))
                for reference in rule.get("sg_refs", []):
                    if reference in peers:
                        opened.append((Rect(_everything(version), ports), {**source, "peer": reference}))
                for prefix_list in rule.get("prefix_lists", []):
                    missing.append(f"prefix list {prefix_list}")
        return opened, missing

    # -- from the internet ------------------------------------------------------

    def from_internet(self, endpoint: Endpoint) -> Reach:
        """Can an arbitrary internet host open a TCP connection to this endpoint?"""
        blocked: list[str] = []
        unknown: Reach | None = None
        for version in endpoint.versions:
            for subnet_id in endpoint.subnet_ids:
                reach = self._from_internet(endpoint, subnet_id, version)
                if reach.state is Tri.TRUE:
                    return reach
                if reach.state is Tri.UNKNOWN:
                    unknown = unknown or reach
                else:
                    blocked.append(reach.blocked_by)
        if unknown:
            return unknown
        return Reach(Tri.FALSE, blocked_by="; ".join(dict.fromkeys(blocked)) or "no public address")

    def _from_internet(self, endpoint: Endpoint, subnet_id: str, version: int) -> Reach:
        requirements: list[str] = []
        evidence: list[str] = []
        traffic = list(public_sources(version))

        routed, ranges, source = self.internet_routed(subnet_id, version)
        if routed is Tri.UNKNOWN:
            requirements.append(f"{subnet_id} must route to an internet gateway ({source})")
        elif routed is Tri.FALSE:
            return Reach(Tri.FALSE, blocked_by=f"{subnet_id} has no route to an internet gateway")
        else:
            traffic = [hit for t in traffic for r in ranges if (hit := t.intersect(r))]
            evidence.append(f"{subnet_id} routes to an internet gateway ({source})")

        traffic = [hit for t in traffic for p in endpoint.ports if (hit := t.intersect(Rect(t.src, p)))]
        used: list[dict[str, Any]] = []
        if endpoint.no_security_groups:
            evidence.append("no security group is attached, so none filters traffic")
        else:
            opened, missing = self._sg_rects(endpoint.security_groups, "ingress", version)
            passed: list[Rect] = []
            for rect, rule in opened:
                hits = [hit for t in traffic if (hit := t.intersect(rect))]
                if _size(hits) >= BROAD[version] // 256:  # ignore rules for single partners
                    used.append(rule)
                passed.extend(hits)
            if _size(passed) >= BROAD[version]:
                traffic = passed
                evidence += [_describe_rule(r) for r in used]
            elif missing:
                requirements.append(
                    f"security group {', '.join(missing)} must allow the internet (not readable)"
                )
            else:
                reason = f"security groups of {endpoint.asset_id} do not admit the internet"
                return Reach(Tri.FALSE, blocked_by=reason)

        nacl = self.nacl(subnet_id)
        if nacl is None:
            requirements.append(f"the network ACL of {subnet_id} must allow the traffic (not readable)")
        else:
            traffic = self._nacl_filter(traffic, nacl, egress=False, version=version)
            traffic = self._with_return_path(traffic, nacl, version)
            if _size(traffic) < BROAD[version]:
                return Reach(
                    Tri.FALSE, blocked_by=f"network ACL {nacl.name or nacl.id} blocks internet traffic"
                )
            evidence.append(f"network ACL {nacl.name or nacl.id} allows the traffic in and the replies out")

        ports = merge_ports(_broad_ports(traffic, version))
        if not ports:
            return Reach(
                Tri.FALSE, blocked_by=f"no port of {endpoint.asset_id} is open to the internet at large"
            )
        return Reach(Tri.UNKNOWN if requirements else Tri.TRUE, ports, evidence, requirements, rules=used)

    def from_clients(self, endpoint: Endpoint, balancer_groups: tuple[str, ...]) -> Reach:
        """Traffic that a Network Load Balancer delivers with the client's address unchanged.

        Rules that name the balancer's security group admit it whatever its address; the network
        ACL of the target's subnet sees the client.
        """
        subnet_id, version = endpoint.subnet_ids[0], 4
        sources = [Rect(t.src, p) for t in public_sources(version) for p in endpoint.ports]
        opened, missing = self._sg_rects(endpoint.security_groups, "ingress", version, balancer_groups)
        used, traffic = [], list[Rect]()
        for rect, rule in opened:
            hits = [hit for t in sources if (hit := t.intersect(rect))]
            if _size(hits) >= BROAD[version] // 256:
                used.append(rule)
            traffic.extend(hits)
        requirements: list[str] = []
        if _size(traffic) < BROAD[version]:
            if not missing:
                return Reach(Tri.FALSE, blocked_by=f"security groups of {endpoint.asset_id} admit no clients")
            requirements.append(f"security group {', '.join(missing)} must admit clients (not readable)")
            traffic = sources
        nacl = self.nacl(subnet_id)
        if nacl is None:
            requirements.append(f"the network ACL of {subnet_id} must admit clients (not readable)")
        else:
            traffic = self._nacl_filter(traffic, nacl, egress=False, version=version)
            if _size(self._with_return_path(traffic, nacl, version)) < BROAD[version]:
                return Reach(Tri.FALSE, blocked_by=f"network ACL {nacl.name or nacl.id} blocks the clients")
        evidence = [_describe_rule(r) for r in used] + ["the load balancer forwards client connections"]
        return Reach(
            Tri.UNKNOWN if requirements else Tri.TRUE,
            list(endpoint.ports),
            evidence,
            requirements,
            rules=used,
        )

    def _with_return_path(self, traffic: list[Rect], nacl: Asset, version: int) -> list[Rect]:
        """NACLs are stateless: keep sources to which replies on some client port may leave."""
        kept: list[Rect] = []
        for rect in traffic:
            replies = self._nacl_filter([Rect(rect.src, (1, 65535))], nacl, egress=True, version=version)
            for low, high in sorted({r.src for r in replies}):
                kept.append(Rect((low, high), rect.ports))
        return kept

    # -- inside a VPC -----------------------------------------------------------

    def between(self, source: Endpoint, target: Endpoint) -> Reach:
        """Can ``source`` open a TCP connection to ``target`` inside one VPC (IPv4)?"""
        source_subnets = [s for i in source.subnet_ids if (s := self.subnet(i))]
        target_subnets = [s for i in target.subnet_ids if (s := self.subnet(i))]
        if not source_subnets or not target_subnets:
            return Reach(Tri.FALSE, blocked_by="subnets are not in the snapshot")
        if source_subnets[0].config["vpc_id"] != target_subnets[0].config["vpc_id"]:
            return Reach(
                Tri.FALSE, blocked_by="different VPCs (peering and transit gateways are not modelled)"
            )

        sources = self._address_rects(source, source_subnets)
        targets = self._address_rects(target, target_subnets)
        requirements: list[str] = []
        used: list[dict[str, Any]] = []
        traffic = [Rect(s.src, p) for s in sources for p in target.ports]

        if not target.no_security_groups:
            opened, missing = self._sg_rects(target.security_groups, "ingress", 4, source.security_groups)
            passed = []
            for rect, rule in opened:
                hits = [hit for t in traffic if (hit := t.intersect(rect))]
                if hits:
                    used.append(rule)
                passed.extend(hits)
            if not passed and not missing:
                return Reach(
                    Tri.FALSE,
                    blocked_by=f"security groups of {target.asset_id} do not admit {source.asset_id}",
                )
            if missing and not passed:
                requirements.append(
                    f"security group {', '.join(missing)} must allow {source.asset_id} (not readable)"
                )
            traffic = passed or traffic

        if not source.no_security_groups:
            opened, missing = self._sg_rects(source.security_groups, "egress", 4, target.security_groups)
            out_ports = [r.ports for r, _ in opened if any(r.intersect(t) for t in targets)]
            narrowed = [hit for t in traffic for p in out_ports if (hit := t.intersect(Rect(t.src, p)))]
            if not narrowed and not missing:
                return Reach(
                    Tri.FALSE, blocked_by=f"egress rules of {source.asset_id} do not allow {target.asset_id}"
                )
            if missing and not narrowed:
                requirements.append(
                    f"egress of {', '.join(missing)} must allow {target.asset_id} (not readable)"
                )
            traffic = narrowed or traffic

        for near in source_subnets:
            for far in target_subnets:
                result = self._between_subnets(near, far, traffic, targets)
                if result is None:
                    requirements.append(
                        f"network ACLs of {_short(near)} and {_short(far)} must allow the traffic (not readable)"
                    )
                    result = traffic
                if result:
                    evidence = [_describe_rule(r) for r in used]
                    evidence.append("both endpoints are in the same VPC and network ACLs allow the traffic")
                    return Reach(
                        Tri.UNKNOWN if requirements else Tri.TRUE,
                        merge_ports(result),
                        evidence,
                        requirements,
                        rules=used,
                    )
        return Reach(Tri.FALSE, blocked_by="network ACLs block traffic between the subnets")

    @staticmethod
    def _address_rects(endpoint: Endpoint, subnets: list[Asset]) -> list[Rect]:
        cidrs = endpoint.addresses or tuple(s.config["cidr"] for s in subnets)
        return [Rect((low, high), ALL_PORTS) for version, low, high in map(cidr_range, cidrs) if version == 4]

    def _between_subnets(
        self, near: Asset, far: Asset, traffic: list[Rect], targets: list[Rect]
    ) -> list[Rect] | None:
        """Apply NACLs in both directions; they do not filter traffic inside one subnet."""
        if near.id == far.id:
            return traffic
        near_nacl, far_nacl = self.nacl(_short(near)), self.nacl(_short(far))
        if near_nacl is None or far_nacl is None:
            return None
        ports = merge_ports(traffic)
        outbound = self._nacl_filter([Rect(t.src, p) for t in targets for p in ports], near_nacl, True, 4)
        inbound = self._nacl_filter(traffic, far_nacl, False, 4)
        passed = [hit for i in inbound for o in outbound if (hit := i.intersect(Rect(i.src, o.ports)))]
        passed = self._with_return_path(passed, far_nacl, 4)
        back = self._nacl_filter([Rect(t.src, (1024, 65535)) for t in targets], near_nacl, False, 4)
        return passed if back else []


def _short(asset: Asset) -> str:
    return asset.id.rsplit("/", 1)[-1]


def _describe_rule(rule: dict[str, Any]) -> str:
    low, high = rule["ports"]
    return f"{rule['name'] or rule['security_group']} allows {rule['peer']} on {format_ports([(low, high)])}"


def _size(rects: Iterable[Rect]) -> int:
    """Number of distinct sources covered."""
    total, last = 0, -1
    for low, high in sorted(r.src for r in rects):
        low = max(low, last + 1)
        if high >= low:
            total += high - low + 1
            last = high
    return total


def _broad_ports(traffic: list[Rect], version: int) -> list[Rect]:
    """Keep the port ranges that a broad set of sources can reach."""
    edges = sorted({p for r in traffic for p in (r.ports[0], r.ports[1] + 1)})
    out: list[Rect] = []
    for low, high in pairwise(edges):
        covering = [r for r in traffic if r.ports[0] <= low and high - 1 <= r.ports[1]]
        if covering and _size(covering) >= BROAD[version]:
            out.append(Rect((0, 0), (low, high - 1)))
    return out


def instance_endpoints(instance: Asset, public_only: bool = False) -> list[Endpoint]:
    out = []
    for nic in instance.get("network_interfaces", []):
        versions = tuple(v for v, key in ((4, "public_ip"), (6, "ipv6")) if nic.get(key))
        if public_only and not versions:
            continue
        out.append(
            Endpoint(
                asset_id=instance.id,
                subnet_ids=(nic["subnet_id"],),
                security_groups=tuple(nic.get("security_groups", [])),
                addresses=(nic["private_ip"],) if nic.get("private_ip") else (),
                versions=versions or (4,),
            )
        )
    return out


def load_balancer_endpoint(balancer: Asset) -> Endpoint:
    groups = tuple(balancer.get("security_groups", []))
    return Endpoint(
        asset_id=balancer.id,
        subnet_ids=tuple(balancer.get("subnet_ids", [])),
        security_groups=groups,
        ports=tuple(
            (int(li["port"]), int(li["port"]))
            for li in balancer.get("listeners", [])
            if li.get("protocol") not in ("UDP", "QUIC")  # only TCP reachability is modelled
        ),
        no_security_groups=not groups and balancer.get("lb_type") == "network",
    )


def database_endpoint(database: Asset) -> Endpoint:
    port = int(database.get("port", 0))
    return Endpoint(
        asset_id=database.id,
        subnet_ids=tuple(database.get("subnet_ids", [])),
        security_groups=tuple(database.get("security_groups", [])),
        ports=((port, port),),
    )
