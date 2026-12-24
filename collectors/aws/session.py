"""Creates guarded AWS sessions. This is the only module that builds boto3 clients."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import boto3
import botocore.session
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from collectors.aws.guard import ReadOnlyGuard
from collectors.base import CollectorError

CONFIG = Config(
    retries={"mode": "standard", "max_attempts": 5},
    connect_timeout=10,
    read_timeout=30,
    user_agent_extra="cspm-read-only",
)


@dataclass(frozen=True)
class AwsTarget:
    """How to reach one account. Holds names only; keys stay in the AWS credential chain."""

    account_id: str | None = None  # when set, collection stops if the credentials belong elsewhere
    name: str = ""
    profile: str | None = None
    role_arn: str | None = None
    external_id: str | None = None
    regions: tuple[str, ...] = ()  # empty means every enabled region
    tags: Mapping[str, str] | None = None


class AwsSession:
    def __init__(self, target: AwsTarget, home_region: str = "us-east-1") -> None:
        self.target = target
        self.home_region = home_region
        self._clients: dict[tuple[str, str], Any] = {}
        try:
            self.guard = ReadOnlyGuard(target.role_arn)
            self._session = self._guarded(profile_name=target.profile)
            if target.role_arn:
                self._session = self._assume(target.role_arn, target.external_id)
            identity = self.client("sts").get_caller_identity()
        except (BotoCoreError, ClientError) as error:
            raise CollectorError(f"cannot sign in to AWS: {describe(error)[0]}") from error
        self.account_id: str = identity["Account"]
        self.caller_arn: str = identity["Arn"]
        if target.account_id and target.account_id != self.account_id:
            raise CollectorError(
                f"the credentials belong to account {self.account_id}, expected {target.account_id}"
            )

    def _guarded(self, **kwargs: Any) -> boto3.Session:
        core = botocore.session.Session()
        self.guard.attach(core)
        return boto3.Session(botocore_session=core, region_name=self.home_region, **_present(kwargs))

    def _assume(self, role_arn: str, external_id: str | None) -> boto3.Session:
        sts = self._session.client("sts", config=CONFIG)
        params = _present({"ExternalId": external_id})
        answer = sts.assume_role(
            RoleArn=role_arn, RoleSessionName="cspm-read-only", DurationSeconds=3600, **params
        )["Credentials"]
        # The new session needs no further AssumeRole.
        self.guard = ReadOnlyGuard()
        return self._guarded(
            aws_access_key_id=answer["AccessKeyId"],
            aws_secret_access_key=answer["SecretAccessKey"],
            aws_session_token=answer["SessionToken"],
        )

    def client(self, service: str, region: str | None = None) -> Any:
        key = (service, region or self.home_region)
        if key not in self._clients:
            self._clients[key] = self._session.client(service, region_name=key[1], config=CONFIG)
        return self._clients[key]


def _present(values: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v}


def describe(error: Exception) -> tuple[str, str]:
    """Error code and message, safe to store: botocore messages carry no credentials."""
    if isinstance(error, ClientError):
        details = error.response.get("Error", {})
        return str(details.get("Code") or "ClientError"), str(details.get("Message") or "")[:500]
    return type(error).__name__, str(error)[:500]
