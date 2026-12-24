"""Typed graph of what configuration lets one entity do to another."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from functools import cached_property
from typing import Any


class Assurance(IntEnum):
    """How much of a step the configuration proves. A path is as strong as its weakest step."""

    THEORETICAL = 0  # needs something configuration cannot show, such as a software flaw
    CONDITIONAL = 1  # holds if a named unknown condition holds
    VALIDATED = 2  # every configuration condition was evaluated and holds; nothing was exploited


class NodeType(StrEnum):
    INTERNET = "internet"
    EXTERNAL_ACCOUNT = "external_account"
    IDENTITY_PROVIDER = "identity_provider"
    USER = "user"
    ROLE = "role"
    ENDPOINT = "network_endpoint"
    COMPUTE = "compute"
    DATA_STORE = "data_store"
    SECRET = "secret"  # noqa: S105 - a node type, not a credential
    ACCOUNT_ADMIN = "account_admin"


class EdgeType(StrEnum):
    NETWORK_REACH = "NETWORK_REACH"
    POTENTIAL_EXECUTION = "POTENTIAL_EXECUTION"
    CAN_EXECUTE_ON = "CAN_EXECUTE_ON"
    RUNS_AS = "RUNS_AS"
    CAN_ASSUME = "CAN_ASSUME"
    CAN_PASS_ROLE_TO = "CAN_PASS_ROLE_TO"  # noqa: S105
    CAN_ESCALATE_TO = "CAN_ESCALATE_TO"
    HAS_ADMIN = "HAS_ADMIN"
    CAN_READ = "CAN_READ"
    CAN_WRITE = "CAN_WRITE"
    CREDENTIAL_FOR = "CREDENTIAL_FOR"


@dataclass(frozen=True)
class Node:
    id: str
    type: NodeType
    label: str
    account_id: str = ""
    region: str = ""
    asset_id: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.value,
            "label": self.label,
            "account_id": self.account_id,
            "region": self.region,
            "asset_id": self.asset_id,
            "attributes": self.attributes,
        }


@dataclass(frozen=True)
class Evidence:
    """A fact from the snapshot that supports an edge."""

    text: str
    asset_id: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"text": self.text, "asset_id": self.asset_id, "detail": self.detail}


@dataclass(frozen=True)
class Fix:
    """A proposed configuration change. ``whatif.apply_fix`` applies it to a snapshot copy;
    no code applies it to a cloud account."""

    kind: str
    target: str  # asset id
    params: dict[str, Any]
    title: str
    impact: str = ""  # what legitimate use the change may disturb
    cli: str = ""
    terraform: str = ""

    @cached_property
    def id(self) -> str:
        return _digest(self.kind, self.target, json.dumps(self.params, sort_keys=True))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "target": self.target,
            "params": self.params,
            "title": self.title,
            "impact": self.impact,
            "cli": self.cli,
            "terraform": self.terraform,
        }


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    type: EdgeType
    assurance: Assurance
    summary: str
    evidence: tuple[Evidence, ...]
    technique: str = ""
    permissions: tuple[str, ...] = ()
    prerequisites: tuple[str, ...] = ()
    conditions: tuple[str, ...] = ()  # unknowns that must hold (CONDITIONAL)
    fixes: tuple[Fix, ...] = ()
    traversable: bool = True
    reference: str = ""

    def __post_init__(self) -> None:
        if not self.evidence:
            raise ValueError(f"edge {self.source} -> {self.target} has no evidence")
        if self.assurance is Assurance.CONDITIONAL and not self.conditions:
            raise ValueError(f"conditional edge {self.source} -> {self.target} names no condition")
        if self.assurance is Assurance.THEORETICAL and not self.prerequisites:
            raise ValueError(f"theoretical edge {self.source} -> {self.target} names no prerequisite")

    @cached_property
    def id(self) -> str:
        return _digest(self.source, self.target, self.type.value, self.technique)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "target": self.target,
            "type": self.type.value,
            "assurance": self.assurance.name,
            "summary": self.summary,
            "technique": self.technique,
            "permissions": list(self.permissions),
            "prerequisites": list(self.prerequisites),
            "conditions": list(self.conditions),
            "evidence": [e.to_dict() for e in self.evidence],
            "fixes": [f.to_dict() for f in self.fixes],
            "traversable": self.traversable,
            "reference": self.reference,
        }


@dataclass(frozen=True)
class BlockedStep:
    """A step that permissions or addressing would allow but a guardrail stops."""

    source: str
    target: str
    type: EdgeType
    control: str  # scp, rcp, boundary, explicit_deny, nacl, kms, public_access_block, imds
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "type": self.type.value,
            "control": self.control,
            "reason": self.reason,
        }


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: dict[str, Edge] = {}
        self.blocked: dict[BlockedStep, None] = {}  # in the order they were found, each once
        self._out: dict[str, list[Edge]] = {}

    def add_node(self, node: Node) -> str:
        self.nodes.setdefault(node.id, node)
        return node.id

    def add_edge(self, edge: Edge) -> None:
        if edge.source not in self.nodes or edge.target not in self.nodes:
            raise KeyError(f"edge {edge.type} refers to an unknown node")
        if edge.source == edge.target:
            return
        outgoing = self._out.setdefault(edge.source, [])
        if known := self.edges.get(edge.id):  # the same step on another basis: the stronger one counts
            if known.assurance >= edge.assurance:
                return
            outgoing.remove(known)
        self.edges[edge.id] = edge
        outgoing.append(edge)

    def block(self, step: BlockedStep) -> None:
        self.blocked[step] = None

    def outgoing(self, node_id: str) -> list[Edge]:
        return self._out.get(node_id, [])

    def without(self, edge_ids: Iterable[str]) -> Graph:
        """A copy lacking the given edges."""
        dropped = set(edge_ids)
        copy = Graph()
        copy.nodes = self.nodes
        copy.blocked = self.blocked
        for edge in self.edges.values():
            if edge.id not in dropped:
                copy.add_edge(edge)
        return copy
