"""Normalised, provider-neutral snapshot of cloud configuration.

A snapshot is what every analysis reads. It distinguishes three states for each
attribute, because confusing them produces false assurance:

* present            - the value is in ``Asset.config``
* known to be absent - ``config[field] is None`` (e.g. a bucket with no policy)
* unknown            - the field is listed in ``Asset.unknown`` with the reason, or missing

``docs/DATABASE.md`` documents the ``config`` keys of every asset type.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1

OrgState = Literal["management", "member", "none", "unknown"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CoverageGap(_Model):
    """A read that did not succeed. A gap is never evidence that something is absent."""

    account_id: str
    region: str = "global"
    service: str
    operation: str
    code: str
    message: str = ""
    asset_types: list[str] = Field(default_factory=list)
    asset_id: str | None = None
    field: str | None = None


class NamedPolicy(_Model):
    name: str
    document: dict[str, Any]
    arn: str | None = None


class PolicyLevel(_Model):
    """Policies attached at one level of an organisation (root, OU or account)."""

    target: str
    policies: list[NamedPolicy] = Field(default_factory=list)


class Account(_Model):
    id: str
    name: str = ""
    org_state: OrgState = "unknown"
    org_id: str | None = None
    # None means "could not be read"; an empty list means "none apply".
    scp_levels: list[PolicyLevel] | None = None
    rcp_levels: list[PolicyLevel] | None = None
    # Asset types that later versions of the collector added and that were listed here. For a
    # snapshot taken before, a type that is missing here is not known, which is not the same as none.
    listed_types: list[str] = Field(default_factory=list)


class Asset(_Model):
    id: str
    type: str
    account_id: str
    region: str = "global"
    name: str = ""
    tags: dict[str, str] = Field(default_factory=dict)
    config: dict[str, Any] = Field(default_factory=dict)
    unknown: dict[str, str] = Field(default_factory=dict)

    def get(self, field: str, default: Any = None) -> Any:
        value = self.config.get(field)
        return default if value is None else value

    def is_unknown(self, field: str) -> bool:
        """A field the snapshot does not mention at all is as unknown as one that failed."""
        return field in self.unknown or (field != "tags" and field not in self.config)


class Snapshot(_Model):
    schema_version: int = SCHEMA_VERSION
    provider: Literal["aws", "azure", "gcp"] = "aws"
    collected_at: datetime
    source: Literal["live", "fixture", "upload"] = "fixture"
    synthetic: bool = True
    description: str = ""
    regions: list[str] = Field(default_factory=list)
    accounts: list[Account] = Field(default_factory=list)
    assets: list[Asset] = Field(default_factory=list)
    gaps: list[CoverageGap] = Field(default_factory=list)


class SnapshotIndex:
    """Read-only lookups over a snapshot."""

    def __init__(self, snapshot: Snapshot) -> None:
        self.snapshot = snapshot
        self.assets: dict[str, Asset] = {a.id: a for a in snapshot.assets}
        self.accounts: dict[str, Account] = {a.id: a for a in snapshot.accounts}
        self._by_type: dict[str, list[Asset]] = {}
        self._short: dict[tuple[str, str], Asset] = {}
        for asset in snapshot.assets:
            self._by_type.setdefault(asset.type, []).append(asset)
            self._short[(asset.type, asset.id.rsplit("/", 1)[-1])] = asset

    def of_type(self, asset_type: str) -> list[Asset]:
        return self._by_type.get(asset_type, [])

    def short(self, asset_type: str, short_id: str | None) -> Asset | None:
        """Look up by the trailing identifier, e.g. ``sg-0abc``."""
        return self._short.get((asset_type, short_id)) if short_id else None

    def all_known(self, asset_type: str, account_id: str) -> bool:
        """Is every asset of a type from ``Account.listed_types`` in the snapshot?"""
        account = self.accounts.get(account_id)
        listed = account is not None and asset_type in account.listed_types
        return listed and not self.gaps_for(asset_type, account_id)

    def gaps_for(self, asset_type: str, account_id: str, region: str | None = None) -> list[CoverageGap]:
        """Gaps that mean assets of this type may be missing from the snapshot."""
        return [
            g
            for g in self.snapshot.gaps
            if asset_type in g.asset_types
            and g.asset_id is None
            and g.account_id == account_id
            and (region is None or g.region in (region, "global"))
        ]
