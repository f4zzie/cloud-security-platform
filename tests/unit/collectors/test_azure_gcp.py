"""The Azure and GCP adapters with the real SDKs and a recorded-style transport. Not tested live."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from analyzers.checks import CheckContext, Status, run_checks
from analyzers.model import Snapshot, SnapshotIndex
from attack_paths.analysis import analyze
from collectors.azure import OWNER_ROLE, AzureCollector
from collectors.azure import WriteRequestBlocked as AzureBlocked
from collectors.gcp import GcpCollector, ReadOnlyHttp
from collectors.gcp import WriteRequestBlocked as GcpBlocked

SUB = "00000000-0000-0000-0000-000000000001"
SCOPE = f"/subscriptions/{SUB}"


def statuses(snapshot: Snapshot) -> dict[str, Status]:
    return {r.check_id: r.status for r in run_checks(CheckContext(SnapshotIndex(snapshot)))}


# -- Azure ------------------------------------------------------------------------------


class Credential:
    def get_token(self, *_: Any, **__: Any) -> Any:
        from azure.core.credentials import AccessToken

        return AccessToken("test", 4_000_000_000)


def azure_transport(answers: dict[str, Any], sent: list[tuple[str, str]]) -> Any:
    from azure.core.pipeline.transport import HttpTransport
    from azure.core.rest import HttpRequest
    from azure.core.rest._http_response_impl import HttpResponseImpl

    class Transport(HttpTransport):  # type: ignore[type-arg]
        def open(self) -> None: ...
        def close(self) -> None: ...
        def __exit__(self, *_: Any) -> None: ...

        def send(self, request: HttpRequest, **_: Any) -> Any:
            path = urlsplit(request.url).path
            sent.append((request.method, path))
            code, body = next((a for suffix, a in answers.items() if path.endswith(suffix)), (404, {}))
            raw = json.dumps(body).encode()

            class Raw:
                headers = {"Content-Type": "application/json"}

            class Response(HttpResponseImpl):
                def body(self) -> bytes:
                    return raw

            response = Response(
                request=request, internal_response=Raw(), status_code=code, reason="", content_type="application/json",
                headers={"Content-Type": "application/json"}, stream_download_generator=None, block_size=None,
            )  # fmt: skip
            response._content = raw
            response._is_closed = True
            return response

    return Transport


AZURE = {
    "/networkSecurityGroups": (200, {"value": [{
        "id": f"{SCOPE}/nsg/web", "name": "web", "location": "westeurope",
        "properties": {"securityRules": [{"name": "ssh", "properties": {
            "priority": 100, "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
            "sourceAddressPrefix": "*", "destinationPortRange": "22"}}]}}]}),
    "/storageAccounts": (200, {"value": [{
        "id": f"{SCOPE}/sa/data", "name": "data", "location": "westeurope", "tags": {"env": "prod"},
        "properties": {"supportsHttpsTrafficOnly": True, "allowBlobPublicAccess": False, "minimumTlsVersion": "TLS1_2"}}]}),
    "/virtualMachines": (200, {"value": [{
        "id": f"{SCOPE}/vm/one", "name": "one", "location": "westeurope", "identity": {"type": "SystemAssigned"},
        "properties": {"hardwareProfile": {"vmSize": "Standard_B1s"}}}]}),
    "/roleAssignments": (200, {"value": [
        {"id": "a", "properties": {"principalId": "p1", "scope": SCOPE, "roleDefinitionId": f"{SCOPE}/x/{OWNER_ROLE}"}},
        {"id": "b", "properties": {"principalId": "p2", "scope": SCOPE + "/resourceGroups/g", "roleDefinitionId": f"{SCOPE}/x/{OWNER_ROLE}"}},
        {"id": "c", "properties": {"principalId": "p3", "scope": SCOPE, "roleDefinitionId": f"{SCOPE}/x/other"}}]}),
}  # fmt: skip
REFUSED = (403, {"error": {"code": "AuthorizationFailed", "message": "no access"}})


def collect_azure(answers: dict[str, Any]) -> tuple[Snapshot, list[tuple[str, str]]]:
    sent: list[tuple[str, str]] = []
    collector = AzureCollector(SUB, "lab", credential=Credential(), transport=azure_transport(answers, sent))
    return collector.collect(), sent


def test_azure_inventory() -> None:
    snapshot, sent = collect_azure(AZURE)
    assert snapshot.gaps == [] and {m for m, _ in sent} == {"GET"}
    by_type = {a.type: a for a in snapshot.assets}
    assert by_type["azure.subscription"].config["owners"] == ["p1"]
    assert by_type["azure.storage.account"].tags == {"env": "prod"}
    assert by_type["azure.compute.vm"].config == {"identity_type": "SystemAssigned", "size": "Standard_B1s"}
    assert statuses(snapshot) == {
        "azure-nsg-admin-ports": Status.FAIL,
        "azure-storage-public-blob": Status.PASS,
        "azure-storage-https": Status.PASS,
        "azure-owner-assignment": Status.PASS,
    }
    assert analyze(snapshot).paths == []


def test_azure_refusals_are_gaps() -> None:
    snapshot, _ = collect_azure(dict.fromkeys(AZURE, REFUSED))
    assert len(snapshot.gaps) == 4 and {g.code for g in snapshot.gaps} == {"AuthorizationFailed"}
    assert set(statuses(snapshot).values()) == {Status.UNKNOWN}


def test_azure_writes_are_blocked_before_sending() -> None:
    from azure.mgmt.storage import StorageManagementClient

    sent: list[tuple[str, str]] = []
    collector = AzureCollector(SUB, credential=Credential(), transport=azure_transport(AZURE, sent))
    client = collector._client(StorageManagementClient)
    with pytest.raises(AzureBlocked):
        client.storage_accounts.delete("group", "data")
    with pytest.raises(AzureBlocked):
        client.storage_accounts.list_keys("group", "data")
    assert sent == []


# -- Google Cloud -------------------------------------------------------------------------


class GoogleTransport:
    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.sent: list[tuple[str, str]] = []

    def request(self, uri: str, method: str = "GET", *_: Any, **__: Any) -> Any:
        import httplib2

        path = urlsplit(uri).path
        self.sent.append((method, path))
        code, body = next((a for suffix, a in self.answers.items() if path.endswith(suffix)), (404, {}))
        return httplib2.Response({"status": code, "content-type": "application/json"}), json.dumps(
            body
        ).encode()

    def close(self) -> None: ...


GCP = {
    "/aggregated/instances": (200, {"items": {"zones/europe-west1-b": {"instances": [{
        "name": "vm", "zone": "https://x/zones/europe-west1-b", "status": "RUNNING",
        "networkInterfaces": [{"accessConfigs": [{"natIP": "198.51.100.7"}]}], "serviceAccounts": [{"email": "sa@x"}]}]},
        "zones/empty": {"warning": {}}}}),
    "/global/firewalls": (200, {"items": [{"name": "ssh", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                                           "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}]}),
    "/storage/v1/b": (200, {"items": [{"name": "open", "location": "EU", "iamConfiguration": {"publicAccessPrevention": "inherited"}}]}),
    "/b/open/iam": (200, {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}),
    ":getIamPolicy": (200, {"bindings": [{"role": "roles/editor", "members": ["user:a@example.com"]}]}),
}  # fmt: skip


def test_gcp_inventory() -> None:
    transport = GoogleTransport(GCP)
    snapshot = GcpCollector("lab-project", http=transport).collect()
    assert snapshot.gaps == []
    assert {m for m, p in transport.sent if not p.endswith(":getIamPolicy")} == {"GET"}
    vm = next(a for a in snapshot.assets if a.type == "gcp.compute.instance")
    assert vm.region == "europe-west1" and vm.config["external_ips"] == ["198.51.100.7"]
    assert statuses(snapshot) == {
        "gcp-bucket-public": Status.FAIL,
        "gcp-firewall-admin-ports": Status.FAIL,
        "gcp-primitive-roles": Status.PASS,
    }


def test_gcp_refusals_are_gaps() -> None:
    refused = (403, {"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "no"}})
    snapshot = GcpCollector("lab-project", http=GoogleTransport(dict.fromkeys(GCP, refused))).collect()
    assert len(snapshot.gaps) == 4 and {g.code for g in snapshot.gaps} == {"PERMISSION_DENIED"}
    assert set(statuses(snapshot).values()) == {Status.UNKNOWN}


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_gcp_writes_are_blocked_before_sending(method: str) -> None:
    transport = GoogleTransport({})
    for uri in ("https://x/v1/projects/p:setIamPolicy", "https://x/v1/projects/p?a=:getIamPolicy"):
        with pytest.raises(GcpBlocked):
            ReadOnlyHttp(transport).request(uri, method)
    assert transport.sent == []
