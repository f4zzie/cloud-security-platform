"""Collects one or more AWS accounts into a single snapshot."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from analyzers.model import Account, Snapshot
from collectors.aws import data, identity, infrastructure
from collectors.aws.reader import FAILURES, Reader
from collectors.aws.session import AwsSession, AwsTarget
from collectors.base import Progress, merge, silent


class AwsCollector:
    provider = "aws"

    def __init__(
        self, targets: Sequence[AwsTarget], *, last_accessed: bool = False, now: datetime | None = None
    ) -> None:
        self.targets = targets
        self.last_accessed = last_accessed
        self.now = now or datetime.now(UTC)

    def collect(self, progress: Progress = silent) -> Snapshot:
        # Sign in everywhere first: a wrong role should fail before minutes of reading.
        sessions = [AwsSession(t) for t in self.targets]
        parts: list[tuple[Reader, Account]] = []
        for session in sessions:
            parts.append(self._account(session, progress))
        self._control_policies(parts)
        return merge([reader.snapshot for reader, _ in parts], self.now)

    def _account(self, session: AwsSession, progress: Progress) -> tuple[Reader, Account]:
        label = session.target.name or session.account_id
        snapshot = Snapshot(collected_at=self.now, source="live", synthetic=False)
        reader = Reader(session, snapshot)
        snapshot.regions = self._regions(reader)
        progress(f"{label}: identities")
        account = identity.organization_state(reader)
        snapshot.accounts.append(account)
        identity.collect_account(reader)
        identity.collect_iam(reader, self.last_accessed)
        keys = data.Keys()
        for region in snapshot.regions:
            progress(f"{label}: {region}")
            data.collect_keys(reader, region, keys)
            infrastructure.collect_network(reader, region)
            infrastructure.collect_compute(reader, region)
            infrastructure.collect_load_balancers(reader, region)
            data.collect_databases(reader, region)
            data.collect_functions(reader, region)
            data.collect_service_resources(reader, region)
            data.collect_secrets(reader, region, keys)
            data.collect_logging(reader, region)
        account.listed_types = ["aws.cloudformation.stack", "aws.codebuild.project"]
        progress(f"{label}: buckets")
        data.collect_buckets(reader, keys)
        if session.lost:
            progress(f"{label}: {session.lost}. The rest is recorded as not read.")
        return reader, account

    @staticmethod
    def _regions(reader: Reader) -> list[str]:
        if reader.session.target.regions:
            return list(reader.session.target.regions)
        try:
            answer = reader.session.client("ec2").describe_regions()
        except FAILURES as error:
            reader.gap("ec2", "DescribeRegions", "global", error)
            return [reader.session.home_region]
        return sorted(r["RegionName"] for r in answer["Regions"])

    @staticmethod
    def _control_policies(parts: Sequence[tuple[Reader, Account]]) -> None:
        """Control policies are readable from the management account; use it for every member."""
        managers = {
            a.org_id: identity.OrganizationPolicies(r) for r, a in parts if a.org_state == "management"
        }
        for reader, account in parts:
            if account.scp_levels is not None or account.org_state == "unknown":
                continue
            # A member may be a delegated administrator, so without a manager it is tried itself.
            source = managers.get(account.org_id) or identity.OrganizationPolicies(reader)
            source.fill(account)
