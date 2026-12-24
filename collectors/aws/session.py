"""Creates guarded AWS sessions. This is the only module that builds boto3 clients.

The session of an assumed role lasts one hour and a large scan takes longer, so it is renewed in
time. Credentials live in memory only. If a session cannot be renewed or AWS says that it has
expired, it is *lost*: every later read fails at once, without a request, and becomes a coverage
gap like any other failed read. What was read before stays valid.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import botocore.session
from botocore.config import Config
from botocore.credentials import CredentialProvider, CredentialResolver, RefreshableCredentials
from botocore.exceptions import BotoCoreError, ClientError, CredentialRetrievalError

from collectors.aws.guard import ReadOnlyGuard
from collectors.base import CollectorError

# Retries are safe because every operation is a read. "standard" repeats throttled calls and
# network failures with growing pauses; a refused permission is not repeated.
# A session that AWS ends early, for example because somebody revoked it, is not replaced.
CONFIG = Config(
    retries={"mode": "standard", "total_max_attempts": 5},
    connect_timeout=10,
    read_timeout=30,
    user_agent_extra="cspm-read-only",
)

log = logging.getLogger(__name__)

SESSION_SECONDS = 3600  # the longest that every role and role chaining permit
RENEW_BEFORE = 15 * 60  # start to renew this long before the end; the old session still works
RETRY_AFTER = timedelta(seconds=60)  # pause between attempts to renew
EXPIRED = frozenset(
    {"ExpiredToken", "ExpiredTokenException", "RequestExpired", "InvalidClientTokenId", "UnrecognizedClientException"}
)  # fmt: skip


class SessionLost(BotoCoreError):
    """The credentials ended during a scan and there are no new ones."""

    fmt = "the AWS session ended during the scan: {reason}"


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
        self.lost: SessionLost | None = None
        try:
            self.guard = ReadOnlyGuard(target.role_arn)
            self._session = self._guarded(profile_name=target.profile)
            if target.role_arn:
                self._session = self._assume(target.role_arn, target.external_id)
            identity = self.client("sts").get_caller_identity()
        except (BotoCoreError, ClientError) as error:
            raise CollectorError(f"cannot sign in to AWS: {describe(error)[0]}") from error
        self._session.events.register("provide-client-params", self._stop_if_lost, unique_id="cspm-lost")
        self._session.events.register("after-call", self._notice_expiry, unique_id="cspm-expiry")
        self.account_id: str = identity["Account"]
        self.caller_arn: str = identity["Arn"]
        if target.account_id and target.account_id != self.account_id:
            raise CollectorError(
                f"the credentials belong to account {self.account_id}, expected {target.account_id}"
            )

    def _stop_if_lost(self, **_: Any) -> None:
        if self.lost:
            raise self.lost

    def _notice_expiry(self, parsed: Any, **_: Any) -> None:
        code = (parsed.get("Error") or {}).get("Code") if isinstance(parsed, dict) else None
        if code in EXPIRED:
            self.lost = SessionLost(reason=f"AWS answered {code}")

    def _guarded(self, credentials: CredentialProvider | None = None, **kwargs: Any) -> boto3.Session:
        core = botocore.session.Session()
        if credentials is not None:  # the only source: no fallback to other credentials of the machine
            core.register_component("credential_provider", CredentialResolver([credentials]))
        self.guard.attach(core)
        return boto3.Session(botocore_session=core, region_name=self.home_region, **_present(kwargs))

    def _assume(self, role_arn: str, external_id: str | None) -> boto3.Session:
        sts = self._session.client("sts", config=CONFIG)
        params = _present({"ExternalId": external_id})

        def sign_in() -> dict[str, str]:
            answer = sts.assume_role(
                RoleArn=role_arn, RoleSessionName="cspm-read-only", DurationSeconds=SESSION_SECONDS, **params
            )["Credentials"]
            return {
                "access_key": answer["AccessKeyId"],
                "secret_key": answer["SecretAccessKey"],
                "token": answer["SessionToken"],
                "expiry_time": answer["Expiration"].isoformat(),
            }

        first = sign_in()
        # The new session needs no further AssumeRole; renewing uses the first one.
        self.guard = ReadOnlyGuard()
        return self._guarded(credentials=_RoleCredentials(_Renewal(self, sign_in, first), first))

    def client(self, service: str, region: str | None = None) -> Any:
        key = (service, region or self.home_region)
        if key not in self._clients:
            self._clients[key] = self._session.client(service, region_name=key[1], config=CONFIG)
        return self._clients[key]


class _Renewal:
    """Renews a session and decides what a failure means."""

    def __init__(
        self, session: AwsSession, sign_in: Callable[[], dict[str, str]], first: dict[str, str]
    ) -> None:
        self.session, self.sign_in, self.current = session, sign_in, first
        self.pause_until = datetime.min.replace(tzinfo=UTC)

    def __call__(self) -> dict[str, str]:
        now = datetime.now(UTC)
        ended = now >= _end(self.current)
        if not ended and now < self.pause_until:
            return self.current
        try:
            fresh = self.sign_in()
        except (BotoCoreError, ClientError) as error:
            problem = ": ".join(describe(error))
            if ended:
                self.session.lost = SessionLost(reason=f"it could not be renewed ({problem})")
                raise self.session.lost from error
            log.warning("the AWS session could not be renewed yet, the old one is still valid: %s", problem)
            self.pause_until = now + RETRY_AFTER
            return self.current
        if _end(fresh) <= now:
            self.session.lost = SessionLost(
                reason="the new session is over already; check this machine's clock"
            )
            raise self.session.lost
        self.current = fresh
        return fresh


def _end(credentials: dict[str, str]) -> datetime:
    return datetime.fromisoformat(credentials["expiry_time"])


class _RoleCredentials(CredentialProvider):
    METHOD = "cspm-assume-role"

    def __init__(self, renew: _Renewal, first: dict[str, str]) -> None:
        super().__init__()
        self.renew, self.first = renew, first

    def load(self) -> RefreshableCredentials:
        return RefreshableCredentials.create_from_metadata(
            self.first, self.renew, self.METHOD, advisory_timeout=RENEW_BEFORE, mandatory_timeout=0
        )


def _present(values: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v}


_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{12,}")


def describe(error: Exception) -> tuple[str, str]:
    """Error code and message, safe to store and to show."""
    if isinstance(error, ClientError):
        details = error.response.get("Error", {})
        code, message = str(details.get("Code") or "ClientError"), str(details.get("Message") or "")
    elif isinstance(error, CredentialRetrievalError):
        # The message repeats what an external program printed, and nobody knows what that is.
        code, message = type(error).__name__, "the configured source of AWS credentials failed"
    else:
        code, message = type(error).__name__, str(error)
    return code, _KEY_ID.sub("(access key id)", message)[:500]
