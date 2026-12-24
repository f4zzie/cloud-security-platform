"""The comparison with AWS's policy simulator, without AWS. This validates the script and shows
that the engine gives the documented answers. It does not show what AWS answers."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest
from botocore.stub import Stubber

from analyzers.iam.evaluator import Outcome
from scripts.validate_iam import (
    CASES,
    Case,
    Refused,
    Simulated,
    agrees,
    ask_simulator,
    compare,
    connect,
    main,
    own_answer,
    simulator_request,
)

ACCOUNT = "123456789012"
BY_ID = {c.id: c for c in CASES}
WORDS = {"allow": "allowed", "implicit_deny": "implicitDeny", "explicit_deny": "explicitDeny"}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_the_engine_gives_the_documented_answer(case: Case) -> None:
    assert own_answer(case).outcome is case.expected


def test_every_required_topic_is_covered() -> None:
    topics = {c.topic for c in CASES if c.simulated}
    assert topics >= {
        "explicit deny", "permissions boundary", "resource policy", "condition", "role assumption",
        "resource-specific permission",
    }  # fmt: skip
    assert sum(c.simulated for c in CASES) >= 10
    assert [c.id for c in CASES if not c.simulated] == ["assume-role-without-trust"]


@pytest.mark.parametrize("case", [c for c in CASES if c.simulated], ids=lambda c: c.id)
def test_requests_have_the_form_that_the_api_accepts(case: Case) -> None:
    """botocore checks the request against AWS's API model; the answer here is made up."""
    iam = boto3.client("iam", region_name="us-east-1")
    request = simulator_request(case, ACCOUNT)
    assert "111111111111" not in json.dumps(request)
    answer = {
        "EvaluationResults": [
            {
                "EvalActionName": case.action,
                "EvalDecision": "implicitDeny",
                "MissingContextValues": ["aws:key"],
            }
        ]
    }
    with Stubber(iam) as stub:
        stub.add_response("simulate_custom_policy", answer, request)
        assert ask_simulator(iam, case, ACCOUNT) == Simulated("implicitDeny", ("aws:key",))


def test_a_difference_is_reported() -> None:
    def simulate(case: Case) -> Simulated:
        if case.expected is Outcome.CONDITIONAL:
            return Simulated("implicitDeny", ("aws:MultiFactorAuthPresent",))
        return Simulated("allowed" if case.id == "boundary-silent" else WORDS[case.expected.value], ())

    rows = {r.case.id: r.verdict for r in compare(CASES, simulate)}
    assert [i for i, verdict in rows.items() if verdict == "DIFFER"] == ["boundary-silent"]
    assert rows["assume-role-without-trust"] == "not compared"


def test_an_open_condition_agrees_only_with_a_named_missing_value() -> None:
    own = own_answer(BY_ID["condition-value-not-known"])
    assert agrees(own, Simulated("implicitDeny", ("aws:MultiFactorAuthPresent",)))
    assert not agrees(own, Simulated("implicitDeny", ()))
    assert not agrees(own, Simulated("allowed", ()))
    assert not agrees(own, Simulated("explicitDeny", ("aws:MultiFactorAuthPresent",)))
    assert not agrees(own, Simulated("implicitDeny", ("aws:SourceIp",)))
    assert not agrees(own, Simulated("implicitDeny", ("aws:SourceIp", "aws:MultiFactorAuthPresent")))
    assert not agrees(own_answer(BY_ID["identity-allow"]), Simulated("allowed", ("aws:SourceIp",)))


def test_offline_run_claims_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    text = capsys.readouterr().out
    assert "validates nothing" in text and " 0 compared" in text and "| agree |" not in text


@pytest.mark.parametrize("arguments", [["--profile", "x"], ["--account", ACCOUNT], ["--role", "arn"]])
def test_profile_and_account_are_needed_together(arguments: list[str]) -> None:
    with pytest.raises(SystemExit):
        main(arguments)


@pytest.fixture
def profile(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> str:
    path = tmp_path / "credentials"
    path.write_text("[lab]\naws_access_key_id = test\naws_secret_access_key = test\n")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(path))
    return "lab"


def test_only_the_two_listed_calls_are_possible(profile: str) -> None:
    from moto import mock_aws

    with mock_aws():
        with pytest.raises(Refused, match="nothing was done"):
            connect(profile, "999999999999", [])
        session = connect(profile, ACCOUNT, [f"arn:aws:iam::{ACCOUNT}:role/named"])
        for service, call, arguments in (
            ("iam", "create_user", {"UserName": "x"}),
            ("iam", "list_users", {}),
            ("s3", "list_buckets", {}),
            ("sts", "assume_role", {"RoleArn": f"arn:aws:iam::{ACCOUNT}:role/other", "RoleSessionName": "x"}),
        ):
            with pytest.raises(Refused, match="not one of the calls"):
                getattr(session.client(service), call)(**arguments)
