"""Builds the attack graph from a snapshot using the IAM and network engines.

The parts live in ``attack_paths.building``; this module gives them their order and adds the nodes.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from analyzers.model import Asset, Snapshot, SnapshotIndex
from analyzers.sensitivity import Override
from attack_paths.building.escalation import EscalationEdges
from attack_paths.building.federation import FederationEdges
from attack_paths.building.identities import IdentityEdges
from attack_paths.building.network import NetworkEdges
from attack_paths.building.resources import ResourceEdges
from attack_paths.building.workbench import DATA_TYPES, INTERNET, Workbench, admin_node, endpoint_node
from attack_paths.graph import Graph, Node, NodeType

__all__ = ["INTERNET", "GraphBuilder", "admin_node", "endpoint_node"]


class GraphBuilder:
    def __init__(self, snapshot: Snapshot, overrides: Mapping[str, Override] | None = None) -> None:
        self.work = Workbench(snapshot, overrides)
        resources = ResourceEdges(self.work)
        self.identities = IdentityEdges(self.work, resources, EscalationEdges(self.work))
        self.federation = FederationEdges(self.work, resources)
        self.network = NetworkEdges(self.work)

    @property
    def index(self) -> SnapshotIndex:
        return self.work.index

    def build(self) -> Graph:
        if self.index.snapshot.provider != "aws":
            return self.work.graph  # Azure and GCP have inventory and checks only
        self._add_nodes()
        for principal in self.work.principals:
            self.identities.add(principal)
        self.federation.add()
        self.network.add()
        return self.work.graph

    def _asset_node(self, asset: Asset, node_type: NodeType, **attributes: Any) -> None:
        info = self.work.classification(asset)
        self.work.graph.add_node(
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
        self.work.graph.add_node(Node(INTERNET, NodeType.INTERNET, "Internet (anyone)"))
        for account in self.work.index.snapshot.accounts:
            label = f"Administrator of {account.name or account.id}"
            self.work.graph.add_node(Node(admin_node(account.id), NodeType.ACCOUNT_ADMIN, label, account.id))
        for asset in self.work.principals:
            node_type = NodeType.USER if asset.type == "aws.iam.user" else NodeType.ROLE
            self._asset_node(asset, node_type)
        for asset_type in ("aws.ec2.instance", "aws.lambda.function"):
            for asset in self.work.index.of_type(asset_type):
                self._asset_node(asset, NodeType.COMPUTE)
        for asset_type in (*DATA_TYPES, "aws.rds.instance"):
            for asset in self.work.index.of_type(asset_type):
                secret = asset_type in ("aws.secretsmanager.secret", "aws.ssm.parameter")
                self._asset_node(asset, NodeType.SECRET if secret else NodeType.DATA_STORE)
