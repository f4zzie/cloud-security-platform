from __future__ import annotations

from datetime import UTC, datetime

import pytest

from analyzers.iam.authorizer import Authorizer
from analyzers.iam.evaluator import Outcome
from analyzers.iam.explorer import ANONYMOUS, Explorer, QuestionError
from analyzers.model import SnapshotIndex
from collectors.authoring import SnapshotBuilder, allow, deny, policy

A = "111111111111"


@pytest.fixture
def world() -> tuple[Explorer, dict[str, str]]:
    b = SnapshotBuilder(datetime(2026, 12, 1, tzinfo=UTC))
    b.account(A)
    ids = {
        "reader": b.user(
            "reader", inline={"p": policy(allow("s3:GetObject", "arn:aws:s3:::data/reports/*"))}
        ),
        "blocked": b.user("blocked", inline={"p": policy(allow("*"), deny("s3:*"))}),
        "nobody": b.user("nobody"),
        "bucket": b.bucket("data"),
    }
    return Explorer(Authorizer(SnapshotIndex(b.snapshot))), ids


def test_object_and_prefix_questions(world: tuple[Explorer, dict[str, str]]) -> None:
    explorer, ids = world
    ask = explorer.check
    assert (
        ask(ids["reader"], "s3:GetObject", "arn:aws:s3:::data/reports/a.csv").decision.outcome
        is Outcome.ALLOW
    )
    assert (
        ask(ids["reader"], "s3:GetObject", "arn:aws:s3:::data/other").decision.outcome
        is Outcome.IMPLICIT_DENY
    )
    whole = ask(ids["reader"], "s3:GetObject", ids["bucket"])
    assert whole.decision.outcome is Outcome.ALLOW and whole.resource == "arn:aws:s3:::data/reports/*"
    assert ask(ANONYMOUS, "s3:GetObject", ids["bucket"]).decision.outcome is Outcome.IMPLICIT_DENY


def test_who_can_lists_everybody_with_a_reason(world: tuple[Explorer, dict[str, str]]) -> None:
    explorer, ids = world
    answers = {a.principal_name: a for a in explorer.who_can("s3:GetObject", ids["bucket"])}
    assert set(answers) == {"Anyone, without credentials", "reader", "blocked", "nobody"}
    assert answers["blocked"].decision.outcome is Outcome.EXPLICIT_DENY
    assert all(a.decision.reason for a in answers.values())


def test_policy_of_a_resource_outside_the_scan_is_unknown(world: tuple[Explorer, dict[str, str]]) -> None:
    explorer, ids = world
    queue = explorer.check(ids["blocked"], "sqs:SendMessage", f"arn:aws:sqs:us-east-1:{A}:orders")
    assert queue.decision.outcome is Outcome.CONDITIONAL  # its queue policy might deny
    instance = explorer.check(ids["blocked"], "ec2:StopInstances", f"arn:aws:ec2:us-east-1:{A}:instance/i-1")
    assert instance.decision.outcome is Outcome.ALLOW  # instances have no policy


@pytest.mark.parametrize(
    ("principal", "action", "resource"),
    [
        ("reader", "s3:*", "*"),
        ("reader", "GetObject", "*"),
        ("reader", "s3:GetObject", "data"),
        ("reader", "s3:GetObject", "arn:aws:s3:::elsewhere/x"),
        ("bucket", "s3:GetObject", "*"),
        ("unknown", "s3:GetObject", "*"),
    ],
)
def test_questions_that_cannot_be_answered(
    world: tuple[Explorer, dict[str, str]], principal: str, action: str, resource: str
) -> None:
    explorer, ids = world
    with pytest.raises(QuestionError):
        explorer.check(ids.get(principal, principal), action, resource)
