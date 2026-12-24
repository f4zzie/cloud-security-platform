"""Long scans: sessions are renewed in time, and one that ends leaves an honest partial scan."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import botocore.client
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError, CredentialRetrievalError

from analyzers.checks import CheckContext, Status, run_checks
from analyzers.model import SnapshotIndex
from collectors.authoring import trust
from collectors.aws import session as sessions
from collectors.aws.collector import AwsCollector
from collectors.aws.session import AwsSession, AwsTarget, SessionLost, describe
from tests.integration.collectors.lab import REGION, A, collect

ROLE = f"arn:aws:iam::{A}:role/scanner"
SCANNER = AwsTarget(regions=(REGION,), name="lab", role_arn=ROLE, external_id="agreed")


class Sts:
    """Counts the sign-ins of the simulated AWS and decides how long each session lasts."""

    def __init__(self, *lifetimes: float | Exception) -> None:
        self.lifetimes = list(lifetimes)
        self.issued: list[dict[str, str]] = []
        self.asked = 0
        self.used: list[str] = []  # access key id of every other request
        self.before: Callable[[str], None] = lambda _: None

    def install(self, monkeypatch: pytest.MonkeyPatch) -> Sts:
        original = botocore.client.BaseClient._make_request

        def patched(client: Any, model: Any, request: Any, context: Any) -> Any:
            self.before(model.name)
            if model.name != "AssumeRole":
                self.used.append(client._request_signer._credentials.access_key)
                return original(client, model, request, context)
            self.asked += 1
            lifetime = self.lifetimes[min(self.asked, len(self.lifetimes)) - 1]
            if isinstance(lifetime, Exception):
                raise lifetime
            http, parsed = original(client, model, request, context)
            parsed["Credentials"]["Expiration"] = datetime.now(UTC) + timedelta(seconds=lifetime)
            self.issued.append(parsed["Credentials"])
            return http, parsed

        monkeypatch.setattr(botocore.client.BaseClient, "_make_request", patched)
        return self


@pytest.fixture
def scanner(aws: None) -> None:
    document = json.dumps(trust({"AWS": f"arn:aws:iam::{A}:root"}))
    boto3.client("iam").create_role(RoleName="scanner", AssumeRolePolicyDocument=document)
    boto3.client("s3").create_bucket(Bucket="data")


def refusal(code: str = "AccessDenied") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "not authorized to assume"}}, "AssumeRole")


def test_a_session_is_used_for_its_whole_life(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sts = Sts(3600).install(monkeypatch)
    snapshot = collect(SCANNER)
    assert sts.asked == 1 and snapshot.gaps == []


def test_a_session_is_renewed_before_it_ends(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sts = Sts(sessions.RENEW_BEFORE - 1, 3600).install(monkeypatch)
    snapshot = collect(SCANNER)
    assert sts.asked == 2 and snapshot.gaps == []
    assert sts.issued[0]["AccessKeyId"] != sts.issued[1]["AccessKeyId"]
    assert sts.used[-1] == sts.issued[1]["AccessKeyId"]


def test_a_failed_renewal_uses_the_rest_of_the_old_session(
    scanner: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    sts = Sts(300, refusal()).install(monkeypatch)
    snapshot = collect(SCANNER)
    assert snapshot.gaps == []
    assert sts.asked == 2  # tried again at most once a minute, not before every read


def test_an_expired_session_leaves_a_partial_scan(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sts = Sts(3600).install(monkeypatch)

    original = AwsSession._notice_expiry

    def answer(self: AwsSession, parsed: Any, **rest: Any) -> None:
        if rest["model"].name == "DescribeInstances":
            parsed = {"Error": {"Code": "ExpiredToken"}}
        original(self, parsed, **rest)

    monkeypatch.setattr(AwsSession, "_notice_expiry", answer)
    sent: list[str] = []
    messages: list[str] = []
    sts.before = sent.append
    snapshot = AwsCollector([SCANNER]).collect(messages.append)
    assert sent[-1] == "DescribeInstances"  # nothing is sent with credentials that have ended
    assert {g.code for g in snapshot.gaps} == {"SessionLost"}
    assert any(a.type == "aws.iam.role" for a in snapshot.assets)  # read before the end
    assert not any(a.type == "aws.s3.bucket" for a in snapshot.assets)
    missing = {t for g in snapshot.gaps for t in g.asset_types}
    assert {"aws.s3.bucket", "aws.lambda.function", "aws.cloudformation.stack"} <= missing
    assert "aws.ec2.security_group" not in missing  # read before the end
    results = run_checks(CheckContext(SnapshotIndex(snapshot)))
    buckets = [r for r in results if r.check_id.startswith("s3-")]
    assert buckets and all(r.status is Status.UNKNOWN for r in buckets)
    assert "session ended" in messages[-1] and "not read" in messages[-1]


@pytest.mark.parametrize("problem", [refusal(), refusal("ServiceUnavailable")])
def test_a_session_that_cannot_be_renewed_is_lost(
    scanner: None, monkeypatch: pytest.MonkeyPatch, problem: Exception
) -> None:
    sts = Sts(300, problem).install(monkeypatch)
    session = AwsSession(SCANNER)
    assert session.lost is None
    # Time passes: the old session is over now.
    late = datetime.now(UTC) + timedelta(seconds=400)
    monkeypatch.setattr(session._session.get_credentials(), "_time_fetcher", lambda: late)

    class Later(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return late

    monkeypatch.setattr(sessions, "datetime", Later)
    asked = sts.asked
    for _ in range(3):
        with pytest.raises(SessionLost, match="could not be renewed"):
            session.client("s3").list_buckets()
    assert sts.asked == asked + 1  # one attempt, then every read stops at once


def test_no_credentials_in_snapshot_messages_or_log(
    scanner: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    sts = Sts(sessions.RENEW_BEFORE - 1, 3600).install(monkeypatch)
    messages: list[str] = []
    stored = AwsCollector([SCANNER]).collect(messages.append).model_dump_json()
    everything = stored + "".join(messages) + caplog.text
    for issued in sts.issued:
        for name in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
            assert issued[name] not in everything


def test_the_text_of_an_error_is_safe_to_store() -> None:
    printed = CredentialRetrievalError(provider="custom-process", error_msg="stderr: secret=abc")
    assert "abc" not in describe(printed)[1]
    key = "ASIA" + "EXAMPLE" * 2 + "QQ"
    denied = ClientError({"Error": {"Code": "Denied", "Message": f"key {key} is not valid"}}, "GetUser")
    assert describe(denied) == ("Denied", "key (access key id) is not valid")


def answers(monkeypatch: pytest.MonkeyPatch, *codes: tuple[int, str]) -> list[int]:
    """The first HTTP answers of S3, before those of the simulation."""
    remaining, sent = list(codes), []

    def send(request: Any, **_: Any) -> AWSResponse | None:
        sent.append(1)
        if not remaining:
            return None
        status, code = remaining.pop(0)
        body = f"<Error><Code>{code}</Code><Message>m</Message></Error>".encode()

        class Raw:
            def stream(self, **_: Any) -> Any:
                yield body

        return AWSResponse(request.url, status, {"content-type": "application/xml"}, Raw())

    original = AwsSession._guarded

    def guarded(self: AwsSession, *args: Any, **kwargs: Any) -> Any:
        made = original(self, *args, **kwargs)
        made.events.register_first("before-send.s3.ListBuckets", send)
        return made

    monkeypatch.setattr(AwsSession, "_guarded", guarded)
    monkeypatch.setattr("botocore.retries.standard.ExponentialBackoff.delay_amount", lambda *_: 0)
    return sent


def test_throttled_and_failed_reads_are_repeated(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sent = answers(monkeypatch, (503, "SlowDown"), (500, "InternalError"))
    assert AwsSession(AwsTarget()).client("s3").list_buckets()["Buckets"]
    assert len(sent) == 3


def test_a_refused_read_is_not_repeated(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sent = answers(monkeypatch, (403, "AccessDenied"))
    session = AwsSession(AwsTarget())
    with pytest.raises(ClientError, match="AccessDenied"):
        session.client("s3").list_buckets()
    assert len(sent) == 1 and session.lost is None


def test_repeated_failures_end(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sent = answers(monkeypatch, *[(503, "SlowDown")] * 20)
    with pytest.raises(ClientError, match="SlowDown"):
        AwsSession(AwsTarget()).client("s3").list_buckets()
    assert len(sent) == 5


def test_an_expired_token_is_noticed_in_the_answer(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sent = answers(monkeypatch, *[(400, "ExpiredToken")] * 20)
    session = AwsSession(AwsTarget())
    with pytest.raises(ClientError, match="ExpiredToken"):
        session.client("s3").list_buckets()
    attempts = len(sent)
    with pytest.raises(SessionLost, match="AWS answered ExpiredToken"):
        session.client("s3").list_buckets()
    assert len(sent) == attempts <= 5


def test_a_revoked_session_is_not_replaced(scanner: None, monkeypatch: pytest.MonkeyPatch) -> None:
    sts = Sts(3600).install(monkeypatch)
    answers(monkeypatch, *[(400, "ExpiredToken")] * 20)
    session = AwsSession(SCANNER)
    with pytest.raises(ClientError, match="ExpiredToken"):
        session.client("s3").list_buckets()
    assert session.lost is not None and sts.asked == 1
