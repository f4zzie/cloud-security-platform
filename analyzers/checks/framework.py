"""Check registry and runner."""

from __future__ import annotations

import importlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from typing import Any

from analyzers.iam.authorizer import Authorizer
from analyzers.model import Asset, SnapshotIndex
from analyzers.network import NetworkAnalyzer
from analyzers.risk import Severity
from analyzers.sensitivity import Classification, Override, classify


class Status(StrEnum):
    PASS = "pass"  # noqa: S105 - a result, not a credential
    FAIL = "fail"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Verdict:
    status: Status
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)


def passed(message: str, **evidence: Any) -> Verdict:
    return Verdict(Status.PASS, message, evidence)


def failed(message: str, **evidence: Any) -> Verdict:
    return Verdict(Status.FAIL, message, evidence)


def unknown(message: str, **evidence: Any) -> Verdict:
    return Verdict(Status.UNKNOWN, message, evidence)


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    asset_id: str
    account_id: str
    region: str
    status: Status
    severity: Severity
    message: str
    evidence: dict[str, Any]


class CheckContext:
    """Everything a check may read."""

    def __init__(
        self,
        index: SnapshotIndex,
        overrides: Mapping[str, Override] | None = None,
        escalations: Mapping[str, list[str]] | None = None,
    ) -> None:
        self.index = index
        self.auth = Authorizer(index)
        self.network = NetworkAnalyzer(index)
        self.now: datetime = index.snapshot.collected_at
        self.overrides = overrides or {}
        # principal ARN -> summaries of ways to administrator access found by the graph
        self.escalations = escalations or {}

    def classification(self, asset: Asset) -> Classification:
        account = self.index.assets.get(f"arn:aws:iam::{asset.account_id}:root")
        return classify(asset, self.overrides, account.tags if account else None)

    def in_account(self, asset_type: str, account_id: str, region: str | None = None) -> list[Asset]:
        return [
            a
            for a in self.index.of_type(asset_type)
            if a.account_id == account_id and (region is None or a.region == region)
        ]

    def age_days(self, timestamp: str) -> int:
        return (self.now - datetime.fromisoformat(timestamp)).days


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    asset_type: str
    severity: Severity
    rationale: str
    remediation: str
    reference: str
    reads: tuple[str, ...]  # config fields; if one is unknown the result is unknown
    function: Callable[[Asset, CheckContext], Verdict | None]
    cli: str = ""
    terraform: str = ""
    cis: str = ""  # CIS AWS Foundations Benchmark v3.0.0 recommendation
    needs_types: tuple[str, ...] = ()  # other asset types whose absence must be trustworthy

    @property
    def provider(self) -> str:
        return self.asset_type.split(".")[0]

    @property
    def service(self) -> str:
        return self.asset_type.split(".")[1]

    def to_dict(self) -> dict[str, Any]:
        names = (
            "id",
            "title",
            "asset_type",
            "severity",
            "rationale",
            "remediation",
            "reference",
            "cli",
            "terraform",
            "cis",
        )
        return {**{n: getattr(self, n) for n in names}, "provider": self.provider, "service": self.service}


_REGISTRY: dict[str, Check] = {}


def check(
    check_id: str,
    title: str,
    asset_type: str,
    severity: Severity,
    *,
    reads: Iterable[str] = (),
    rationale: str,
    remediation: str,
    reference: str,
    cli: str = "",
    terraform: str = "",
    cis: str = "",
    needs_types: Iterable[str] = (),
) -> Callable[
    [Callable[[Asset, CheckContext], Verdict | None]], Callable[[Asset, CheckContext], Verdict | None]
]:
    """Register a check. The function returns None when the check does not apply to the asset."""

    def register(
        function: Callable[[Asset, CheckContext], Verdict | None],
    ) -> Callable[[Asset, CheckContext], Verdict | None]:
        if check_id in _REGISTRY:
            raise ValueError(f"duplicate check id {check_id}")
        _REGISTRY[check_id] = Check(
            check_id, title, asset_type, severity, rationale, remediation, reference, tuple(reads), function, cli, terraform, cis,
            tuple(needs_types),
        )  # fmt: skip
        return function

    return register


for _module in ("aws_iam", "aws_data", "aws_compute", "aws_logging", "multicloud"):
    importlib.import_module(f"analyzers.checks.{_module}")

CHECKS: dict[str, Check] = dict(sorted(_REGISTRY.items()))


def _verdict(item: Check, asset: Asset, context: CheckContext) -> Verdict | None:
    for name in item.reads:
        if asset.is_unknown(name):
            return unknown(
                f"{name.replace('_', ' ')} could not be read: {asset.unknown.get(name, 'not collected')}"
            )
    verdict = item.function(asset, context)
    region = None if asset.region == "global" else asset.region
    gaps = [g for t in item.needs_types for g in context.index.gaps_for(t, asset.account_id, region)]
    # A partial listing can prove what it contains, but not that nothing else exists.
    if gaps and (verdict is None or not verdict.evidence.get("conclusive")):
        return unknown(
            f"{gaps[0].service}:{gaps[0].operation} failed ({gaps[0].code})", region=gaps[0].region
        )
    if verdict is not None and not verdict.evidence:
        # The values that led to the verdict are its evidence.
        return replace(verdict, evidence={name: asset.config.get(name) for name in item.reads})
    return verdict


def run_checks(context: CheckContext) -> list[CheckResult]:
    index = context.index
    provider = index.snapshot.provider
    results: list[CheckResult] = []

    def add(item: Check, asset_id: str, account: str, region: str, verdict: Verdict) -> None:
        results.append(
            CheckResult(
                item.id,
                asset_id,
                account,
                region,
                verdict.status,
                item.severity,
                verdict.message,
                verdict.evidence,
            )
        )

    for item in CHECKS.values():
        if item.provider != provider:
            continue
        for asset in index.of_type(item.asset_type):
            verdict = _verdict(item, asset, context)
            if verdict is not None:
                add(item, asset.id, asset.account_id, asset.region, verdict)
        # Listing failures: assets may exist that nobody saw.
        for gap in index.snapshot.gaps:
            if item.asset_type in gap.asset_types and gap.asset_id is None:
                account = f"arn:aws:iam::{gap.account_id}:root" if provider == "aws" else gap.account_id
                message = f"resources could not be listed: {gap.service}:{gap.operation} failed ({gap.code})"
                add(
                    item,
                    account,
                    gap.account_id,
                    gap.region,
                    unknown(message, operation=f"{gap.service}:{gap.operation}", error=gap.code),
                )
    return results
