"""The product cannot change an AWS account: the guard, its list and the shipped policy."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

import boto3
import botocore.session
import pytest

from collectors.aws.collector import AwsCollector
from collectors.aws.guard import (
    DATA_OPERATIONS,
    READ_EXCEPTIONS,
    READ_OPERATIONS,
    READ_VERBS,
    ReadOnlyGuard,
    WriteAttemptBlocked,
    scanner_policy,
)
from collectors.aws.session import AwsSession, AwsTarget

ROOT = Path(__file__).parents[3]
ALLOWED = [(s, o) for s, operations in READ_OPERATIONS.items() for o in operations]


@pytest.mark.parametrize(("service", "operation"), ALLOWED)
def test_list_holds_only_reads(service: str, operation: str) -> None:
    assert operation.startswith(READ_VERBS) or (service, operation) in READ_EXCEPTIONS
    assert (service, operation) not in DATA_OPERATIONS
    model = botocore.session.Session().get_service_model(service)
    assert operation in model.operation_names


def test_exceptions_stay_minimal() -> None:
    assert {
        ("iam", "GenerateServiceLastAccessedDetails"),  # starts a report about past use
        ("codebuild", "BatchGetProjects"),  # a read, listed as such by AWS
    } == READ_EXCEPTIONS


def _never_sent(session: AwsSession) -> list[Any]:
    sent: list[Any] = []
    session._session._session.register("before-send", lambda request, **_: sent.append(request))
    return sent


@pytest.mark.parametrize(
    ("service", "method", "params"),
    [
        ("s3", "delete_bucket", {"Bucket": "some-bucket"}),
        ("s3", "put_bucket_policy", {"Bucket": "some-bucket", "Policy": "{}"}),
        ("s3", "get_object", {"Bucket": "some-bucket", "Key": "k"}),
        ("iam", "create_user", {"UserName": "x"}),
        (
            "iam",
            "attach_user_policy",
            {"UserName": "x", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        ),
        ("ec2", "terminate_instances", {"InstanceIds": ["i-1"]}),
        ("ec2", "authorize_security_group_ingress", {"GroupId": "sg-1"}),
        ("secretsmanager", "get_secret_value", {"SecretId": "x"}),
        ("ssm", "get_parameter", {"Name": "x"}),
        ("ssm", "send_command", {"DocumentName": "x"}),
        ("lambda", "invoke", {"FunctionName": "x"}),
        ("kms", "decrypt", {"CiphertextBlob": b"x"}),
        ("sts", "assume_role", {"RoleArn": "arn:aws:iam::111111111111:role/x", "RoleSessionName": "x"}),
        ("dynamodb", "scan", {"TableName": "x"}),  # a service that is not on the list at all
    ],
)
def test_other_operations_are_blocked_before_a_request_exists(
    aws: None, service: str, method: str, params: dict[str, Any]
) -> None:
    session = AwsSession(AwsTarget())
    sent = _never_sent(session)
    with pytest.raises(WriteAttemptBlocked):
        getattr(session.client(service), method)(**params)
    assert sent == []


def test_second_barrier_works_without_the_first(aws: None) -> None:
    session = AwsSession(AwsTarget())
    sent = _never_sent(session)
    session._session._session.unregister("provide-client-params", unique_id="cspm-read-only")
    with pytest.raises(WriteAttemptBlocked):
        session.client("iam").create_user(UserName="x")
    assert sent == []


def test_second_barrier_also_checks_the_role_to_assume(aws: None) -> None:
    core = botocore.session.Session()
    guard = ReadOnlyGuard("arn:aws:iam::222222222222:role/cspm-scanner")
    guard.attach(core)
    core.unregister("provide-client-params", unique_id="cspm-read-only")
    sent: list[Any] = []
    core.register("before-send", lambda request, **_: sent.append(request))
    sts = boto3.Session(botocore_session=core, region_name="us-east-1").client("sts")
    with pytest.raises(WriteAttemptBlocked):
        sts.assume_role(RoleArn="arn:aws:iam::222222222222:role/admin", RoleSessionName="scan")
    assert sent == []


def test_every_operation_of_the_listed_services_is_judged_by_the_list() -> None:
    guard = ReadOnlyGuard()
    core = botocore.session.Session()
    for service, allowed in READ_OPERATIONS.items():
        for operation in core.get_service_model(service).operation_names:
            if operation in allowed:
                guard.check(service, operation)
            else:
                with pytest.raises(WriteAttemptBlocked):
                    guard.check(service, operation)


def test_only_the_configured_role_can_be_assumed(aws: None) -> None:
    role = "arn:aws:iam::222222222222:role/cspm-scanner"
    session = AwsSession(AwsTarget(role_arn=role))
    assert session.account_id == "222222222222"
    with pytest.raises(WriteAttemptBlocked):  # the scanner session itself may not go further
        session.client("sts").assume_role(RoleArn=role, RoleSessionName="x")
    with pytest.raises(WriteAttemptBlocked):
        ReadOnlyGuard(role).check("sts", "AssumeRole", {"RoleArn": "arn:aws:iam::222222222222:role/admin"})


def test_a_full_collection_makes_only_listed_calls(aws: None) -> None:
    calls: list[str] = []
    original = ReadOnlyGuard.check

    def spy(self: ReadOnlyGuard, service: str, operation: str, params: Any = None) -> None:
        original(self, service, operation, params)
        calls.append(operation)

    boto3.client("s3").create_bucket(Bucket="bucket-one")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(ReadOnlyGuard, "check", spy)
        AwsCollector([AwsTarget(regions=("us-east-1",))]).collect()
    assert len(calls) > 30
    exceptions = {operation for _, operation in READ_EXCEPTIONS}
    assert all(c.startswith(READ_VERBS) or c in exceptions for c in calls)


def test_shipped_policy_matches_the_list() -> None:
    shipped = json.loads((ROOT / "collectors/policies/aws-scanner-policy.json").read_text())
    assert shipped == scanner_policy()
    actions = shipped["Statement"][0]["Action"]
    assert not any("*" in a for a in actions)
    assert not {"s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt"} & set(
        actions
    )


def test_sessions_are_created_in_one_place_only() -> None:
    """No other module may build an AWS client, because it would lack the guard."""
    offenders = []
    for package in ("backend", "collectors", "analyzers", "attack_paths"):
        for path in (ROOT / package).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
                module = node.module or "" if isinstance(node, ast.ImportFrom) else ""
                if any(n.split(".")[0] == "boto3" for n in [*names, module]):
                    offenders.append(path.relative_to(ROOT).as_posix())
    assert offenders == ["collectors/aws/session.py"]
