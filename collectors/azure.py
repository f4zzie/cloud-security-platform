"""Azure inventory subset: virtual machines, storage accounts, network security groups and role
assignments of one subscription. Needs the ``azure`` extra. Resource Manager is read with GET only.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from analyzers.model import Account, Asset, CoverageGap, Snapshot
from collectors.base import CollectorError, Progress, silent

OWNER_ROLE = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"  # built-in role "Owner", same id everywhere


class WriteRequestBlocked(RuntimeError):
    """A request other than GET was about to be sent."""


def _read_only_policy() -> Any:
    from azure.core.pipeline.policies import SansIOHTTPPolicy

    class ReadOnlyPolicy(SansIOHTTPPolicy):
        def on_request(self, request: Any) -> None:
            if request.http_request.method != "GET":
                raise WriteRequestBlocked(f"{request.http_request.method} is not allowed")

    return ReadOnlyPolicy()


def _rest(model: Any) -> dict[str, Any]:
    """REST representation of an SDK model, whichever generation of the SDK it comes from."""
    raw = model.serialize(keep_readonly=True) if hasattr(model, "serialize") else model.as_dict()
    return dict(raw)


class AzureCollector:
    provider = "azure"

    def __init__(
        self,
        subscription_id: str,
        name: str = "",
        *,
        credential: Any = None,
        transport: Callable[[], Any] | None = None,
        now: datetime | None = None,
    ) -> None:
        self.subscription_id = subscription_id
        self.name = name
        self.now = now or datetime.now(UTC)
        self._credential = credential
        self._transport = transport

    def _client(self, kind: Any) -> Any:
        options: dict[str, Any] = {"per_call_policies": [_read_only_policy()]}
        if self._transport:
            options["transport"] = self._transport()
        return kind(self._credential, self.subscription_id, **options)

    def collect(self, progress: Progress = silent) -> Snapshot:
        try:
            from azure.core.exceptions import AzureError
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.authorization import AuthorizationManagementClient
            from azure.mgmt.compute import ComputeManagementClient
            from azure.mgmt.network import NetworkManagementClient
            from azure.mgmt.storage import StorageManagementClient
        except ImportError as error:
            raise CollectorError("Azure support is not installed (uv sync --extra azure)") from error
        self._credential = self._credential or DefaultAzureCredential()
        snapshot = Snapshot(provider="azure", collected_at=self.now, source="live", synthetic=False)
        snapshot.accounts.append(Account(id=self.subscription_id, name=self.name, org_state="none"))
        subscription = self._asset("azure.subscription", f"/subscriptions/{self.subscription_id}", self.name)
        snapshot.assets.append(subscription)

        def read(
            service: str, operation: str, asset_type: str, listing: Callable[[], Iterable[Any]]
        ) -> list[dict[str, Any]] | None:
            progress(f"{service}: {operation}")
            try:
                return [_rest(item) for item in listing()]
            except AzureError as error:
                details = getattr(error, "error", None)
                code = str(getattr(details, "code", None) or type(error).__name__)
                on_subscription = asset_type == "azure.subscription"
                snapshot.gaps.append(
                    CoverageGap(
                        account_id=self.subscription_id, service=service, operation=operation, code=code,
                        message=str(getattr(error, "message", error))[:500],
                        asset_types=[] if on_subscription else [asset_type],
                        asset_id=subscription.id if on_subscription else None, field="owners" if on_subscription else None,
                    )
                )  # fmt: skip
                if on_subscription:
                    subscription.unknown["owners"] = f"{service}:{operation} failed ({code})"
                return None

        network = self._client(NetworkManagementClient)
        listing = network.network_security_groups.list_all
        for item in read("network", "networkSecurityGroups/list", "azure.network.nsg", listing) or []:
            rules = (item.get("properties") or {}).get("securityRules")
            asset = self._resource("azure.network.nsg", item)
            if rules is None:
                asset.unknown["rules"] = "not returned"
            else:
                asset.config["rules"] = [_rule(r) for r in rules]
            snapshot.assets.append(asset)
        storage = self._client(StorageManagementClient)
        listing = storage.storage_accounts.list
        for item in read("storage", "storageAccounts/list", "azure.storage.account", listing) or []:
            properties = item.get("properties") or {}
            asset = self._resource("azure.storage.account", item)
            # Accounts created before the setting existed do not return it, and then it means "allowed".
            asset.config["allow_blob_public_access"] = properties.get("allowBlobPublicAccess") is not False
            asset.config["https_only"] = bool(properties.get("supportsHttpsTrafficOnly", False))
            asset.config["minimum_tls_version"] = properties.get("minimumTlsVersion")
            snapshot.assets.append(asset)
        compute = self._client(ComputeManagementClient)
        listing = compute.virtual_machines.list_all
        for item in read("compute", "virtualMachines/listAll", "azure.compute.vm", listing) or []:
            asset = self._resource("azure.compute.vm", item)
            asset.config["identity_type"] = (item.get("identity") or {}).get("type")
            hardware = (item.get("properties") or {}).get("hardwareProfile") or {}
            asset.config["size"] = hardware.get("vmSize")
            snapshot.assets.append(asset)
        access = self._client(AuthorizationManagementClient)
        listing = access.role_assignments.list_for_subscription
        assignments = read("authorization", "roleAssignments/list", "azure.subscription", listing)
        if assignments is not None:
            owners = [
                p.get("principalId", "")
                for p in (a.get("properties") or {} for a in assignments)
                if str(p.get("roleDefinitionId", "")).lower().endswith(OWNER_ROLE)
                and str(p.get("scope", "")).rstrip("/").lower() == subscription.id.lower()
            ]
            subscription.config["owners"] = sorted(owners)
            subscription.config["role_assignments"] = len(assignments)
        snapshot.regions = sorted({a.region for a in snapshot.assets if a.region != "global"})
        return snapshot

    def _asset(self, kind: str, asset_id: str, name: str, region: str = "global", tags: Any = None) -> Asset:
        return Asset(
            id=asset_id, type=kind, account_id=self.subscription_id, region=region, name=name,
            tags={str(k): str(v) for k, v in (tags or {}).items()},
        )  # fmt: skip

    def _resource(self, kind: str, item: dict[str, Any]) -> Asset:
        return self._asset(kind, item["id"], item.get("name", ""), item.get("location") or "global", item.get("tags"))  # fmt: skip


def _rule(item: dict[str, Any]) -> dict[str, Any]:
    p = item.get("properties") or {}

    def values(single: str, several: str) -> list[str]:
        return [str(v) for v in [p.get(single), *(p.get(several) or [])] if v]

    return {
        "name": item.get("name", ""),
        "priority": int(p.get("priority", 4096)),
        "direction": p.get("direction", ""),
        "access": p.get("access", ""),
        "protocol": p.get("protocol", "*"),
        "sources": values("sourceAddressPrefix", "sourceAddressPrefixes"),
        "ports": values("destinationPortRange", "destinationPortRanges"),
    }
