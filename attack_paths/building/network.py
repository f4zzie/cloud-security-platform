"""Workloads and the network: who reaches them, and what code on them holds."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from analyzers.iam.tri import Tri
from analyzers.model import Asset
from analyzers.network import (
    Endpoint,
    Reach,
    database_endpoint,
    format_ports,
    instance_endpoints,
    load_balancer_endpoint,
)
from attack_paths import fixes
from attack_paths.building.workbench import ASSURANCE, INTERNET, Workbench, endpoint_node
from attack_paths.graph import Assurance, Edge, EdgeType, Evidence, Fix


class NetworkEdges:
    def __init__(self, work: Workbench) -> None:
        self.work = work
        self._ingress_fixes: dict[tuple[str, str, int, int], Fix] = {}

    def add(self) -> None:
        self._workload_edges()
        self._internet_edges()
        self._lateral_edges()
        self._credential_edges()

    def _workload_edges(self) -> None:
        by_profile: dict[str, Asset] = {}
        for candidate in self.work.roles:
            for arn in candidate.get("instance_profiles", []):
                by_profile.setdefault(arn, candidate)
        for instance in self.work.index.of_type("aws.ec2.instance"):
            profile = instance.get("instance_profile_arn")
            if not profile or instance.get("state") != "running":
                continue
            role = by_profile.get(profile)
            if role is None:
                continue
            imds = instance.get("imds") or {}
            if imds.get("http_endpoint") == "disabled":
                self.work.block(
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
        for function in self.work.index.of_type("aws.lambda.function"):
            found = self.work.index.assets.get(function.get("role_arn", ""))
            if found is not None:
                self._runs_as(function, found, "lambda.amazonaws.com", f"execution role {found.id}")

    def _runs_as(self, compute: Asset, role: Asset, service: str, how: str) -> None:
        decision = self.work.service_trust(service, role)
        allowed, evidence, conditions = self.work.decide(
            compute.id, role.id, EdgeType.RUNS_AS, [(f"trust of {service} in {role.name}", decision)]
        )
        if allowed is Tri.FALSE:
            return
        self.work.graph.add_edge(
            Edge(
                compute.id, role.id, EdgeType.RUNS_AS, ASSURANCE[allowed],
                f"Code on {compute.name} holds the credentials of role {role.name}",
                (Evidence(how, compute.id), *evidence), conditions=conditions, fixes=(fixes.detach_role(compute, role.id),),
            )
        )  # fmt: skip

    def _internet_edges(self) -> None:
        for instance in self.work.index.of_type("aws.ec2.instance"):
            if instance.get("state") != "running":
                continue
            for endpoint in instance_endpoints(instance, public_only=True):
                reach = self.work.network.from_internet(endpoint)
                if self._reach_edge(INTERNET, instance, reach, "The internet"):
                    self._potential_execution(instance, reach.ports)
        for balancer in self.work.index.of_type("aws.elbv2.load_balancer"):
            if balancer.get("scheme") != "internet-facing":
                continue
            source = load_balancer_endpoint(balancer)
            if self._reach_edge(INTERNET, balancer, self.work.network.from_internet(source), "The internet"):
                self._target_edges(balancer, source)
        for database in self.work.index.of_type("aws.rds.instance"):
            if database.get("publicly_accessible"):
                reach = self.work.network.from_internet(database_endpoint(database))
                if self._reach_edge(INTERNET, database, reach, "The internet"):
                    self._potential_login(database)
        for function in self.work.index.of_type("aws.lambda.function"):
            self._function_url_edge(function)

    def _target_edges(self, balancer: Asset, source: Endpoint) -> None:
        for target in balancer.get("targets", []):
            instance = (
                self.work.index.short("aws.ec2.instance", target["id"])
                if target["type"] == "instance"
                else None
            )
            function = self.work.index.assets.get(target["id"]) if target["type"] == "lambda" else None
            if function is not None:
                evidence = (
                    Evidence(
                        f"{balancer.name} forwards requests to {function.name}", balancer.id, dict(target)
                    ),
                )
                node = self.work.endpoint(function, f"{function.name} (behind {balancer.name})")
                self.work.graph.add_edge(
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
                reach = self.work.network.between(
                    replace(source, ports=((port, port),), addresses=()), target_side
                )
                if balancer.get("lb_type") == "network":
                    reach = _either_address(
                        reach, self.work.network.from_clients(target_side, source.security_groups)
                    )
                if self._reach_edge(endpoint_node(balancer.id), instance, reach, balancer.name):
                    self._potential_execution(instance, reach.ports)

    def _reach_edge(self, source: str, target: Asset, reach: Reach, who: str) -> bool:
        if reach.state is Tri.FALSE:
            if "network ACL" in reach.blocked_by:
                node = self.work.endpoint(target)
                self.work.block(source, node, EdgeType.NETWORK_REACH, "nacl", reach.blocked_by)
            return False
        node = self.work.endpoint(target)
        proposals = [self._restrict_ingress(r) for r in reach.rules]
        evidence = [Evidence(text, target.id) for text in reach.evidence] or [
            Evidence("network placement", target.id)
        ]
        ports = format_ports(reach.ports)
        edge = Edge(
            source, node, EdgeType.NETWORK_REACH, ASSURANCE[reach.state],
            f"{who} can open TCP connections to {target.name} on {ports}",
            tuple(evidence), conditions=tuple(reach.requirements), fixes=_unique(proposals),
        )  # fmt: skip
        known = self.work.graph.edges.get(edge.id)
        if known is not None and known.summary != edge.summary:
            # Another interface or target port: a way of its own, which its own fixes must close.
            edge = replace(edge, technique=f"port {ports}")
        self.work.graph.add_edge(edge)
        return True

    def _restrict_ingress(self, rule: dict[str, Any]) -> Fix:
        key = (rule["security_group"], rule["peer"], *rule["ports"])
        if key not in self._ingress_fixes:
            self._ingress_fixes[key] = fixes.restrict_ingress(self.work.index.assets[key[0]], rule)
        return self._ingress_fixes[key]

    def _potential_execution(self, compute: Asset, ports: list[tuple[int, int]]) -> None:
        imds = compute.get("imds") or {}
        optional = imds.get("http_tokens") == "optional"
        where = f" on {format_ports(ports)}" if ports else ""
        need = f"A flaw in the service listening{where}, or valid credentials for it."
        if optional:
            need += " IMDSv1 is accepted, so a request forgery flaw would expose the role credentials."
        self.work.graph.add_edge(
            Edge(
                endpoint_node(compute.id), compute.id, EdgeType.POTENTIAL_EXECUTION, Assurance.THEORETICAL,
                f"A flaw in the exposed service could give code execution on {compute.name}",
                (Evidence(f"{compute.name} accepts connections{where}; its software was not assessed", compute.id),),
                prerequisites=(need,),
            )
        )  # fmt: skip

    def _potential_login(self, database: Asset) -> None:
        self.work.graph.add_edge(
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
        caller = self.work.auth.anonymous
        open_url = self.work.auth.check(
            caller, "lambda:InvokeFunctionUrl", function.id, function, {"lambda:FunctionUrlAuthType": "NONE"}
        )
        allowed, evidence, conditions = self.work.decide(
            INTERNET, node, EdgeType.NETWORK_REACH, [("lambda:InvokeFunctionUrl", open_url)]
        )
        if allowed is Tri.FALSE:
            return
        invoke = self.work.auth.check(
            caller, "lambda:InvokeFunction", function.id, function, {"lambda:InvokedViaFunctionUrl": "true"}
        )
        if invoke.allowed is not Tri.TRUE:
            conditions += (
                "the function URL must predate October 2025, because newer URLs also need lambda:InvokeFunction to be public",
            )
        self.work.endpoint(function, f"{function.name} (function URL)")
        self.work.graph.add_edge(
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
        instances = [i for i in self.work.index.of_type("aws.ec2.instance") if i.get("state") == "running"]
        entered = {e.target for e in self.work.graph.edges.values()}
        queue = [i for i in instances if i.id in entered]
        seen = {i.id for i in queue}
        endpoints = {i.id: instance_endpoints(i) for i in instances}
        while queue:
            source = queue.pop()
            for near in endpoints[source.id]:
                for target in instances:
                    if target.id == source.id or target.account_id != source.account_id:
                        continue
                    for far in endpoints[target.id]:
                        reach = self.work.network.between(near, far)
                        if self._reach_edge(source.id, target, reach, source.name):
                            self._potential_execution(target, reach.ports)
                            if target.id not in seen:
                                seen.add(target.id)
                                queue.append(target)
                for database in self.work.index.of_type("aws.rds.instance"):
                    if self._reach_edge(
                        source.id,
                        database,
                        self.work.network.between(near, database_endpoint(database)),
                        source.name,
                    ):
                        self._potential_login(database)

    def _credential_edges(self) -> None:
        for database in self.work.index.of_type("aws.rds.instance"):
            secret = self.work.index.assets.get(database.get("master_user_secret_arn", ""))
            if secret is None:
                continue
            endpoint = endpoint_node(database.id)
            public = any(
                e.source == INTERNET and e.target == endpoint for e in self.work.graph.edges.values()
            )
            conditions = () if public else (f"the holder must have network access to {database.name}",)
            self.work.graph.add_edge(
                Edge(
                    secret.id, database.id, EdgeType.CREDENTIAL_FOR,
                    Assurance.VALIDATED if public else Assurance.CONDITIONAL,
                    f"Secret {secret.name} holds the master credentials of {database.name}",
                    (Evidence(f"{database.name} names {secret.id} as its master user secret", database.id),),
                    conditions=conditions,
                )
            )  # fmt: skip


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


def _unique(items: Iterable[Fix]) -> tuple[Fix, ...]:
    return tuple({f.id: f for f in items}.values())
