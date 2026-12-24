"""Google Cloud inventory subset: instances, firewall rules, buckets and the project's IAM policy.
Needs the ``gcp`` extra. Uses the API descriptions that ship with the client library.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from analyzers.model import Account, Asset, CoverageGap, Snapshot
from collectors.base import CollectorError, Progress, silent

SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only"]


class WriteRequestBlocked(RuntimeError):
    """A request that is not a read was about to be sent."""


class ReadOnlyHttp:
    """Wraps the transport. Reading an IAM policy is the one read that Google defines as POST."""

    def __init__(self, http: Any) -> None:
        self._http = http

    def request(self, uri: str, method: str = "GET", *args: Any, **kwargs: Any) -> Any:
        reads_policy = method == "POST" and urlsplit(uri).path.endswith(":getIamPolicy")
        if method != "GET" and not reads_policy:
            raise WriteRequestBlocked(f"{method} is not allowed")
        return self._http.request(uri, method, *args, **kwargs)

    def close(self) -> None:
        self._http.close()


class GcpCollector:
    provider = "gcp"

    def __init__(
        self, project_id: str, name: str = "", *, http: Any = None, now: datetime | None = None
    ) -> None:
        self.project_id = project_id
        self.name = name
        self.now = now or datetime.now(UTC)
        self._http = http

    def _transport(self) -> Any:
        if self._http is not None:
            return self._http
        import google.auth
        import google_auth_httplib2
        import httplib2

        try:
            credentials, _ = google.auth.default(scopes=SCOPES)
        except google.auth.exceptions.DefaultCredentialsError as error:
            raise CollectorError("no Google Cloud credentials were found") from error
        return google_auth_httplib2.AuthorizedHttp(credentials, http=httplib2.Http(timeout=30))

    def collect(self, progress: Progress = silent) -> Snapshot:
        try:
            from google.auth.exceptions import GoogleAuthError
            from googleapiclient.discovery import build
            from googleapiclient.errors import HttpError
        except ImportError as error:
            raise CollectorError("Google Cloud support is not installed (uv sync --extra gcp)") from error
        http = ReadOnlyHttp(self._transport())
        failures = (HttpError, GoogleAuthError, OSError)
        snapshot = Snapshot(provider="gcp", collected_at=self.now, source="live", synthetic=False)
        snapshot.accounts.append(Account(id=self.project_id, name=self.name, org_state="none"))
        project = Asset(id=f"//cloudresourcemanager.googleapis.com/projects/{self.project_id}", type="gcp.project",
                        account_id=self.project_id, name=self.name or self.project_id)  # fmt: skip
        snapshot.assets.append(project)

        def service(name: str, version: str) -> Any:
            return build(name, version, http=http, static_discovery=True, cache_discovery=False)

        def gap(api: str, operation: str, error: Exception, **extra: Any) -> str:
            code, message = _describe(error)
            snapshot.gaps.append(CoverageGap(account_id=self.project_id, service=api, operation=operation, code=code,
                                             message=message, **extra))  # fmt: skip
            return code

        def pages(api: str, operation: str, kind: str, collection: Any, method: str, key: str, **params: Any) -> list[Any]:  # fmt: skip
            progress(f"{api}: {operation}")
            items: list[Any] = []
            try:
                request = getattr(collection, method)(**params)
                while request is not None:
                    answer = request.execute()
                    found = answer.get(key) or []
                    if isinstance(found, dict):  # aggregated lists are grouped by zone
                        for scope in found.values():
                            items.extend(scope.get("instances") or [])
                    else:
                        items.extend(found)
                    request = getattr(collection, f"{method}_next")(request, answer)
            except failures as error:
                gap(api, operation, error, asset_types=[kind])
            return items

        def field(asset: Asset, name: str, api: str, operation: str, call: Callable[[], Any]) -> None:
            try:
                asset.config[name] = [
                    {"role": b["role"], "members": b.get("members", []), "conditional": "condition" in b}
                    for b in call().execute().get("bindings", [])
                ]
            except failures as error:
                code = gap(api, operation, error, asset_id=asset.id, field=name)
                asset.unknown[name] = f"{api}:{operation} failed ({code})"

        compute = service("compute", "v1")
        for item in pages("compute", "instances.aggregatedList", "gcp.compute.instance", compute.instances(),
                          "aggregatedList", "items", project=self.project_id):  # fmt: skip
            snapshot.assets.append(self._instance(item))
        for item in pages("compute", "firewalls.list", "gcp.compute.firewall", compute.firewalls(), "list", "items",
                          project=self.project_id):  # fmt: skip
            snapshot.assets.append(self._firewall(item))
        storage = service("storage", "v1")
        for item in pages("storage", "buckets.list", "gcp.storage.bucket", storage.buckets(), "list", "items",
                          project=self.project_id):  # fmt: skip
            settings = item.get("iamConfiguration") or {}
            bucket = Asset(
                id=f"//storage.googleapis.com/{item['name']}", type="gcp.storage.bucket", account_id=self.project_id,
                region=str(item.get("location", "global")).lower(), name=item["name"], tags=item.get("labels") or {},
                config={"public_access_prevention": settings.get("publicAccessPrevention", "inherited"),
                        "uniform_access": bool((settings.get("uniformBucketLevelAccess") or {}).get("enabled"))},
            )  # fmt: skip
            field(bucket, "bindings", "storage", "buckets.getIamPolicy",
                  lambda name=item["name"]: storage.buckets().getIamPolicy(bucket=name))  # type: ignore[misc]  # fmt: skip
            snapshot.assets.append(bucket)
        manager = service("cloudresourcemanager", "v1")
        field(project, "bindings", "cloudresourcemanager", "projects.getIamPolicy",
              lambda: manager.projects().getIamPolicy(resource=self.project_id, body={}))  # fmt: skip
        snapshot.regions = sorted({a.region for a in snapshot.assets if a.region != "global"})
        return snapshot

    def _instance(self, item: dict[str, Any]) -> Asset:
        zone = str(item.get("zone", "")).rsplit("/", 1)[-1]
        interfaces = item.get("networkInterfaces") or []
        return Asset(
            id=f"//compute.googleapis.com/projects/{self.project_id}/zones/{zone}/instances/{item['name']}",
            type="gcp.compute.instance", account_id=self.project_id, region=zone.rsplit("-", 1)[0] or "global", name=item["name"],
            tags=item.get("labels") or {},
            config={
                "state": item.get("status"),
                "external_ips": [a["natIP"] for n in interfaces for a in n.get("accessConfigs") or [] if a.get("natIP")],
                "service_accounts": [a.get("email") for a in item.get("serviceAccounts") or []],
            },
        )  # fmt: skip

    def _firewall(self, item: dict[str, Any]) -> Asset:
        return Asset(
            id=f"//compute.googleapis.com/projects/{self.project_id}/global/firewalls/{item['name']}",
            type="gcp.compute.firewall", account_id=self.project_id, name=item["name"],
            config={
                "direction": item.get("direction", "INGRESS"),
                "disabled": bool(item.get("disabled", False)),
                "source_ranges": item.get("sourceRanges") or [],
                "allowed": [
                    {"protocol": str(a.get("IPProtocol", "")).lower(), "ports": a.get("ports") or []} for a in item.get("allowed") or []
                ],
            },
        )  # fmt: skip


def _describe(error: Exception) -> tuple[str, str]:
    content = getattr(error, "content", None)
    if content:
        try:
            body = json.loads(content)["error"]
            return str(body.get("status") or body.get("code")), str(body.get("message", ""))[:500]
        except (ValueError, KeyError, TypeError, AttributeError):
            return type(error).__name__, "the error response could not be read"
    return type(error).__name__, str(error)[:500]
