"""Compare the built-in IAM evaluation with AWS's own policy simulator.

    uv run python scripts/validate_iam.py                                       # offline: own answers only
    uv run python scripts/validate_iam.py --profile test --account 123456789012 # ask AWS as well

Offline, nothing is contacted and nothing is validated; the table shows what would be compared.
With a profile, the script calls ``sts:GetCallerIdentity`` and ``iam:SimulateCustomPolicy``. The
simulator evaluates the policies sent with the request, so no policy, user or bucket is created or
changed. ``--role`` additionally tries ``sts:AssumeRole`` on roles that exist in the test account,
because the simulator does not support the trust policies of roles. docs/AWS_VALIDATION.md explains
the procedure.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from analyzers.iam.authorizer import Authorizer
from analyzers.iam.evaluator import Decision, Outcome
from analyzers.model import SnapshotIndex
from collectors.authoring import SnapshotBuilder, allow, deny, policy, trust

A, B = "111111111111", "222222222222"
USER, ROLE = f"arn:aws:iam::{A}:user/caller", f"arn:aws:iam::{A}:role/caller"
BUCKET = "arn:aws:s3:::cspm-validation"
TARGET = f"arn:aws:iam::{A}:role/target"
_GUIDE = "https://docs.aws.amazon.com/IAM/latest/UserGuide/"
LOGIC = _GUIDE + "reference_policies_evaluation-logic.html"
BOUNDARY = _GUIDE + "access_policies_boundaries.html"
CROSS = _GUIDE + "reference_policies_evaluation-logic-cross-account.html"
CONDITION = _GUIDE + "reference_policies_elements_condition.html"
PASS = _GUIDE + "id_roles_use_passrole.html"
ASSUME = _GUIDE + "id_roles_use_permissions-to-switch.html"
SIMULATOR = "https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html"
Document = dict[str, Any]


def names(who: str, action: str, resource: str = f"{BUCKET}/*", effect: str = "Allow") -> Document:
    return policy({"Effect": effect, "Principal": {"AWS": who}, "Action": action, "Resource": resource})


@dataclass(frozen=True)
class Case:
    id: str
    topic: str
    action: str
    resource: str
    expected: Outcome  # what the AWS documentation says
    reference: str
    identity: tuple[Document, ...] = ()
    boundary: Document | None = None
    resource_policy: Document | None = None  # of the bucket, or the trust policy of the role
    context: Mapping[str, str] = field(default_factory=dict)
    caller: str = USER
    owner: str = A  # account of the bucket

    @property
    def simulated(self) -> bool:
        """The simulator knows no trust policies. It can judge the caller's side of a role
        assumption, which decides the case only if the role trusts the caller."""
        return self.topic != "missing trust"


GET, OBJECT = "s3:GetObject", f"{BUCKET}/report.csv"
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
TO_EC2 = policy(
    allow("iam:PassRole", TARGET, Condition={"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}})
)
TRUSTED = trust({"AWS": f"arn:aws:iam::{A}:root"})
OTHER = policy(allow("logs:DescribeLogGroups"))  # the simulator wants at least one policy
ALLOWED, IMPLICIT, EXPLICIT, OPEN = (
    Outcome.ALLOW, Outcome.IMPLICIT_DENY, Outcome.EXPLICIT_DENY, Outcome.CONDITIONAL
)  # fmt: skip

CASES: tuple[Case, ...] = (
    Case("identity-allow", "identity policy", GET, OBJECT, ALLOWED, LOGIC, (policy(allow(GET)),)),
    Case("nothing-allows", "identity policy", GET, OBJECT, IMPLICIT, LOGIC, (OTHER,)),
    Case("explicit-deny", "explicit deny", GET, OBJECT, EXPLICIT, LOGIC, (policy(allow("s3:*")), policy(deny(GET)))),
    Case("deny-of-another-action", "explicit deny", GET, OBJECT, ALLOWED, LOGIC, (policy(allow("s3:*"), deny("s3:DeleteObject")),)),
    Case("not-action", "explicit deny", GET, OBJECT, EXPLICIT, LOGIC, (policy(allow("*"), {"Effect": "Deny", "NotAction": "iam:*", "Resource": "*"}),)),
    Case("this-resource", "resource-specific permission", GET, OBJECT, ALLOWED, LOGIC, (policy(allow(GET, f"{BUCKET}/*.csv")),)),
    Case("another-resource", "resource-specific permission", GET, OBJECT, IMPLICIT, LOGIC, (policy(allow(GET, f"{BUCKET}/public/*")),)),
    Case("not-resource", "resource-specific permission", GET, OBJECT, EXPLICIT, LOGIC, (policy(allow(GET), {"Effect": "Deny", "Action": GET, "NotResource": f"{BUCKET}/public/*"}),)),
    Case("boundary-silent", "permissions boundary", GET, OBJECT, IMPLICIT, BOUNDARY, (policy(allow("s3:*")),), policy(allow("ec2:*"))),
    Case("boundary-allows", "permissions boundary", GET, OBJECT, ALLOWED, BOUNDARY, (policy(allow("s3:*")),), policy(allow(GET))),
    Case("boundary-denies", "permissions boundary", GET, OBJECT, EXPLICIT, BOUNDARY, (policy(allow("s3:*")),), policy(allow("*"), deny(GET))),
    Case("boundary-and-bucket-policy-naming-the-user", "permissions boundary", GET, OBJECT, ALLOWED, SIMULATOR, (OTHER,), policy(allow("ec2:*")), names(USER, GET)),
    Case("boundary-and-bucket-policy-naming-the-role", "permissions boundary", GET, OBJECT, IMPLICIT, BOUNDARY, (OTHER,), policy(allow("ec2:*")), names(ROLE, GET), caller=ROLE),
    Case("bucket-policy-alone", "resource policy", GET, OBJECT, ALLOWED, LOGIC, (OTHER,), None, names(USER, GET)),
    Case("bucket-policy-naming-the-account", "resource policy", GET, OBJECT, IMPLICIT, LOGIC, (OTHER,), None, names(f"arn:aws:iam::{A}:root", GET)),
    Case("bucket-policy-denies", "resource policy", GET, OBJECT, EXPLICIT, LOGIC, (policy(allow("s3:*")),), None, names(USER, GET, effect="Deny")),
    Case("other-account-bucket-policy-only", "resource policy", GET, OBJECT, IMPLICIT, CROSS, (OTHER,), None, names(USER, GET), owner=B),
    Case("other-account-both-sides", "resource policy", GET, OBJECT, ALLOWED, CROSS, (policy(allow(GET)),), None, names(USER, GET), owner=B),
    Case("condition-holds", "condition", GET, OBJECT, ALLOWED, CONDITION, (policy(allow(GET, Condition=MFA)),), context={"aws:MultiFactorAuthPresent": "true"}),
    Case("condition-fails", "condition", GET, OBJECT, IMPLICIT, CONDITION, (policy(allow(GET, Condition=MFA)),), context={"aws:MultiFactorAuthPresent": "false"}),
    Case("condition-value-not-known", "condition", GET, OBJECT, OPEN, CONDITION, (policy(allow(GET, Condition=MFA)),)),
    Case("pass-role-to-the-named-service", "condition", "iam:PassRole", TARGET, ALLOWED, PASS, (TO_EC2,), context={"iam:PassedToService": "ec2.amazonaws.com"}),
    Case("pass-role-to-another-service", "condition", "iam:PassRole", TARGET, IMPLICIT, PASS, (TO_EC2,), context={"iam:PassedToService": "lambda.amazonaws.com"}),
    Case("assume-this-role", "role assumption", "sts:AssumeRole", TARGET, ALLOWED, ASSUME, (policy(allow("sts:AssumeRole", TARGET)),), None, TRUSTED),
    Case("assume-another-role", "role assumption", "sts:AssumeRole", TARGET, IMPLICIT, ASSUME, (policy(allow("sts:AssumeRole", f"{TARGET}-2")),), None, TRUSTED),
    Case("assume-role-denied", "role assumption", "sts:AssumeRole", TARGET, EXPLICIT, ASSUME, (policy(allow("sts:*"), deny("sts:AssumeRole", TARGET)),), None, TRUSTED),
    Case("assume-role-without-trust", "missing trust", "sts:AssumeRole", TARGET, IMPLICIT, ASSUME, (policy(allow("sts:AssumeRole", TARGET)),), None, trust({"Service": "ec2.amazonaws.com"})),
)  # fmt: skip


def own_answer(case: Case) -> Decision:
    """What the product's engine says, through the same code as in a scan."""
    b = SnapshotBuilder(datetime(2026, 1, 1, tzinfo=UTC))
    b.account(A)
    if case.owner == B:
        b.account(B)
    if case.resource == TARGET:
        b.role("target", case.resource_policy or trust({"Service": "ec2.amazonaws.com"}))
    else:
        b.bucket(BUCKET.rsplit(":", 1)[-1], policy=case.resource_policy)
    b.use(A)
    inline = {f"policy-{i}": document for i, document in enumerate(case.identity)}
    boundary = b.managed_policy("boundary", case.boundary) if case.boundary else None
    if case.caller == USER:
        b.user("caller", inline=inline, boundary=boundary)
    else:
        b.role("caller", trust({"Service": "ec2.amazonaws.com"}), inline=inline, boundary=boundary)
    auth = Authorizer(SnapshotIndex(b.snapshot))
    asset = b.find(TARGET if case.resource == TARGET else BUCKET)
    return auth.check(auth.principal(case.caller), case.action, case.resource, asset, dict(case.context))


@dataclass(frozen=True)
class Simulated:
    decision: str
    missing: tuple[str, ...]


def simulator_request(case: Case, account: str) -> dict[str, Any]:
    """The request, with the made-up account number replaced by the test account's."""

    def text(value: Any) -> str:
        return (value if isinstance(value, str) else json.dumps(value)).replace(A, account)

    request: dict[str, Any] = {
        "PolicyInputList": [text(p) for p in case.identity],
        "ActionNames": [case.action],
        "ResourceArns": [text(case.resource)],
        "CallerArn": text(case.caller),
    }
    if case.boundary:
        request["PermissionsBoundaryPolicyInputList"] = [text(case.boundary)]
    if case.resource_policy and case.resource != TARGET:
        request["ResourcePolicy"] = text(case.resource_policy)
        request["ResourceOwner"] = text(f"arn:aws:iam::{case.owner}:root")
    if case.context:
        request["ContextEntries"] = [
            {"ContextKeyName": k, "ContextKeyValues": [v], "ContextKeyType": "boolean" if v in ("true", "false") else "string"}
            for k, v in case.context.items()
        ]  # fmt: skip
    return request


def ask_simulator(iam: Any, case: Case, account: str) -> Simulated:
    (result,) = iam.simulate_custom_policy(**simulator_request(case, account))["EvaluationResults"]
    return Simulated(result["EvalDecision"], tuple(result.get("MissingContextValues") or ()))


_AWS_WORDS = {ALLOWED: "allowed", IMPLICIT: "implicitDeny", EXPLICIT: "explicitDeny"}


def agrees(own: Decision, aws: Simulated) -> bool:
    """The simulator answers yes or no. Where the engine answers "it depends", the simulator must
    refuse and say that a context value was missing."""
    if own.outcome is OPEN:
        # Only the documented condition form can be compared. Fail closed for
        # unfamiliar requirements rather than matching any missing context key.
        expected: set[str] = set()
        for requirement in own.requirements:
            match = re.match(r"^\S+ ([a-zA-Z0-9:./_-]+) \[", requirement)
            if not match:
                return False
            expected.add(match[1].casefold())
        supplied = {key.casefold() for key in aws.missing}
        return bool(expected) and aws.decision == "implicitDeny" and expected == supplied
    return not aws.missing and aws.decision == _AWS_WORDS[own.outcome]


@dataclass(frozen=True)
class Row:
    case: Case
    own: str
    aws: str  # empty if AWS was not asked
    verdict: str  # agree, DIFFER, not compared
    documented: bool  # the engine says what the documentation says


def compare(cases: Sequence[Case], simulate: Callable[[Case], Simulated] | None) -> list[Row]:
    rows = []
    for case in cases:
        own = own_answer(case)
        documented = own.outcome is case.expected
        if simulate is None or not case.simulated:
            rows.append(Row(case, own.outcome.value, "", "not compared", documented))
            continue
        aws = simulate(case)
        said = aws.decision + (f" (missing {', '.join(aws.missing)})" if aws.missing else "")
        verdict = "agree" if agrees(own, aws) else "DIFFER"
        rows.append(Row(case, own.outcome.value, said, verdict, documented))
    return rows


def report(rows: Sequence[Row], source: str) -> str:
    compared = [r for r in rows if r.verdict != "not compared"]
    lines = [
        f"Source of the AWS answers: {source}",
        f"{len(rows)} cases, {len(compared)} compared, {sum(r.verdict == 'DIFFER' for r in rows)} differences",
        "",
        "| Case | Topic | Engine | AWS | Result |",
        "|---|---|---|---|---|",
    ]
    lines += [f"| {r.case.id} | {r.case.topic} | {r.own} | {r.aws or '-'} | {r.verdict} |" for r in rows]
    return "\n".join(lines) + "\n"


# -- the test account ---------------------------------------------------------------

CALLS = frozenset({"GetCallerIdentity", "SimulateCustomPolicy"})


class Refused(SystemExit):
    pass


def connect(profile: str, account: str, roles: Sequence[str]) -> Any:
    """A session that can make the calls above, and assume the named roles, and nothing else."""
    import boto3
    import botocore.session

    def only_listed(params: dict[str, Any], model: Any, **_: Any) -> None:
        if model.name in CALLS or (model.name == "AssumeRole" and params.get("RoleArn") in roles):
            return
        raise Refused(f"{model.name} is not one of the calls of this script")

    core = botocore.session.Session(profile=profile)
    core.register("provide-client-params", only_listed)
    session = boto3.Session(botocore_session=core, region_name="us-east-1")
    actual = session.client("sts").get_caller_identity()["Account"]
    if actual != account:
        raise Refused(f"profile {profile} belongs to account {actual}, not to {account}; nothing was done")
    return session


def may_assume(session: Any, role: str) -> str:
    """The real answer about a role. The credentials in it are dropped at once."""
    from botocore.exceptions import ClientError

    try:
        session.client("sts").assume_role(
            RoleArn=role, RoleSessionName="cspm-validation", DurationSeconds=900
        )
    except ClientError as error:
        code = error.response["Error"]["Code"]
        if code == "AccessDenied":
            return "refused"
        raise
    return "allowed"


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--profile", help="AWS profile of the test account")
    parser.add_argument("--account", help="number of the test account; must match the profile")
    parser.add_argument("--role", action="append", default=[], help="role to try to assume; may be repeated")
    parser.add_argument("--output", type=Path, help="write the table to this file")
    options = parser.parse_args(arguments)
    if bool(options.profile) != bool(options.account) or (options.role and not options.profile):
        parser.error("--profile and --account belong together, and --role needs both")
    if options.profile:
        session = connect(options.profile, options.account, options.role)
        iam = session.client("iam")
        rows = compare(CASES, lambda case: ask_simulator(iam, case, options.account))
        text = report(rows, f"iam:SimulateCustomPolicy, {datetime.now(UTC):%Y-%m-%d %H:%M} UTC")
        for role in options.role:
            text += f"\nsts:AssumeRole on {role}: {may_assume(session, role)}\n"
    else:
        rows = compare(CASES, None)
        text = report(rows, "none. AWS was not asked, so this run validates nothing.")
    if options.output:
        options.output.write_text(text)
    sys.stdout.write(text)
    return 1 if any(r.verdict == "DIFFER" or not r.documented for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
