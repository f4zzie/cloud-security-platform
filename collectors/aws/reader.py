"""Reads that never lose a failure: every error becomes a coverage gap."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from analyzers.model import Asset, CoverageGap, Snapshot
from collectors.aws.session import AwsSession, describe

FAILURES = (BotoCoreError, ClientError)


class Reader:
    """Collects one account into ``snapshot``."""

    def __init__(self, session: AwsSession, snapshot: Snapshot) -> None:
        self.session = session
        self.snapshot = snapshot
        self.account_id = session.account_id

    # -- results ----------------------------------------------------------------

    def arn(self, service: str, region: str, resource: str) -> str:
        return f"arn:aws:{service}:{region}:{self.account_id}:{resource}"

    def add(
        self, asset_type: str, asset_id: str, region: str = "global", *, name: str = "", tags: Any = None, **config: Any
    ) -> Asset:  # fmt: skip
        asset = Asset(
            id=asset_id,
            type=asset_type,
            account_id=self.account_id,
            region=region,
            name=name,
            tags=tags if isinstance(tags, dict) else tag_map(tags),
            config=config,
        )
        self.snapshot.assets.append(asset)
        return asset

    def gap(self, service: str, operation: str, region: str, error: Exception, **extra: Any) -> str:
        code, message = describe(error)
        self.snapshot.gaps.append(
            CoverageGap(
                account_id=self.account_id,
                region=region,
                service=service,
                operation=operation,
                code=code,
                message=message,
                **extra,
            )
        )
        return code

    # -- reads ------------------------------------------------------------------

    def listing(
        self, service: str, method: str, key: str, region: str | None = None, *, types: Iterable[str], **params: Any
    ) -> list[dict[str, Any]]:  # fmt: skip
        """All items of a paginated listing. Pages read before a failure are kept; the gap says
        that items of ``types`` may be missing."""
        client = self.session.client(service, region)
        operation = client.meta.method_to_api_mapping[method]
        items: list[dict[str, Any]] = []
        try:
            if client.can_paginate(method):
                for page in client.get_paginator(method).paginate(**params):
                    items.extend(page.get(key) or [])
            else:
                token: dict[str, Any] = {}
                while True:
                    page = getattr(client, method)(**params, **token)
                    items.extend(page.get(key) or [])
                    if not page.get("NextToken"):
                        break
                    token = {"NextToken": page["NextToken"]}
        except FAILURES as error:
            self.gap(service, operation, region or "global", error, asset_types=list(types))
        return items

    def field(
        self,
        asset: Asset,
        name: str,
        service: str,
        method: str,
        region: str | None = None,
        *,
        value: Callable[[dict[str, Any]], Any],
        absent: dict[str, Any] | None = None,
        **params: Any,
    ) -> Any:
        """Read one attribute of an asset. ``absent`` maps error codes that mean "not configured"
        to the value to store; every other failure makes the attribute unknown."""
        client = self.session.client(service, region)
        operation = client.meta.method_to_api_mapping[method]
        try:
            result = value(getattr(client, method)(**params))
        except ClientError as error:
            code = describe(error)[0]
            if code not in (absent or {}):
                # ``value`` may make follow-up calls, so name the one that failed.
                self._unknown(asset, name, service, error.operation_name, error)
                return None
            result = (absent or {})[code]
        except BotoCoreError as error:
            self._unknown(asset, name, service, operation, error)
            return None
        if name == "tags":
            asset.tags = result
        else:
            asset.config[name] = result
        return result

    def _unknown(self, asset: Asset, name: str, service: str, operation: str, error: Exception) -> None:
        code = self.gap(service, operation, asset.region, error, asset_id=asset.id, field=name)
        asset.unknown[name] = f"{service}:{operation} failed ({code})"

    def mark_unknown(self, assets: Iterable[Asset], name: str, reason: str) -> None:
        """For attributes that come from a listing which failed (the gap is already recorded)."""
        for asset in assets:
            asset.config.pop(name, None)
            asset.unknown[name] = reason

    def failed(self, operation: str, region: str | None = None) -> str | None:
        """Reason if the given account-wide operation failed in the region."""
        for gap in self.snapshot.gaps:
            if gap.operation == operation and gap.region == (region or "global") and gap.asset_id is None:
                return f"{gap.service}:{operation} failed ({gap.code})"
        return None


def tag_map(tags: Any) -> dict[str, str]:
    return {str(t.get("Key", "")): str(t.get("Value", "")) for t in tags or []}


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None
