"""Resolution of policies and context from a snapshot, and access to data stores."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from analyzers.iam.authorizer import Authorizer
from analyzers.iam.evaluator import Outcome
from analyzers.model import SnapshotIndex
from collectors.authoring import SnapshotBuilder, allow, deny, policy

NOW = datetime(2026, 12, 1, tzinfo=UTC)
A, B = "111111111111", "222222222222"
ALLOW, COND, DENY, IMPLICIT = Outcome.ALLOW, Outcome.CONDITIONAL, Outcome.EXPLICIT_DENY, Outcome.IMPLICIT_DENY
OPEN = dict.fromkeys(
    ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"), False
)
CLOSED = dict.fromkeys(OPEN, True)
READ = policy(allow("s3:GetObject"))


def org() -> SnapshotBuilder:
    b = SnapshotBuilder(NOW)
    b.account(A, org_id="o-1")
    b.account(B, org_id="o-1")
    return b


def read(b: SnapshotBuilder, principal: str, store: str, write: bool = False) -> Outcome:
    auth = Authorizer(SnapshotIndex(b.snapshot))
    who = auth.anonymous if principal == "anonymous" else auth.principal(principal)
    access = auth.data_access(who, auth.index.assets[store], write)
    assert access is not None
    return access.decision.outcome


def test_group_policies_apply_to_members() -> None:
    b = org()
    group = b.group("readers", inline={"r": READ})
    user = b.user("u", groups=[group])
    assert read(b, user, b.bucket("x")) is ALLOW


def test_policy_that_is_not_in_the_snapshot_is_unknown() -> None:
    b = org()
    user = b.user("u", attached=["arn:aws:iam::aws:policy/Missing"])
    assert read(b, user, b.bucket("x")) is COND


def test_group_that_is_not_in_the_snapshot_is_unknown() -> None:
    b = org()
    assert read(b, b.user("u", groups=[b.arn("iam", "group/gone")]), b.bucket("x")) is COND


@pytest.mark.parametrize(
    ("state", "expected"), [("none", ALLOW), ("management", ALLOW), ("unknown", COND), ("member", COND)]
)
def test_unreadable_scps_only_matter_to_members(state: Any, expected: Outcome) -> None:
    b = org()
    b.snapshot.accounts[1].scp_levels = None
    b.snapshot.accounts[1].org_state = state
    assert read(b, b.user("u", inline={"r": READ}), b.bucket("x")) is expected


def test_prefix_grant_is_found_and_scoped() -> None:
    b = org()
    bucket = b.bucket("x")
    user = b.user("u", inline={"r": policy(allow("s3:GetObject", "arn:aws:s3:::x/reports/*"))})
    auth = Authorizer(SnapshotIndex(b.snapshot))
    access = auth.data_access(auth.principal(user), auth.index.assets[bucket])
    assert access and access.decision.outcome is ALLOW and access.resource == "arn:aws:s3:::x/reports/*"


def test_prefix_grant_that_is_denied() -> None:
    b = org()
    statements = [allow("s3:GetObject", "arn:aws:s3:::x/reports/*"), deny("s3:*", "arn:aws:s3:::x/reports/*")]
    assert read(b, b.user("u", inline={"r": policy(*statements)}), b.bucket("x")) is DENY


def test_principal_tag_and_resource_tag_conditions() -> None:
    b = org()
    same_team = {"StringEquals": {"aws:ResourceTag/team": "${aws:PrincipalTag/team}"}}
    grant = policy(allow("secretsmanager:GetSecretValue", Condition=same_team))
    red = b.user("red", tags={"team": "red"}, inline={"r": grant})
    blue = b.user("blue", tags={"team": "blue"}, inline={"r": grant})
    untagged = b.user("untagged", inline={"r": grant})
    secret = b.secret("s", tags={"team": "red"})
    assert [read(b, u, secret) for u in (red, blue, untagged)] == [ALLOW, IMPLICIT, IMPLICIT]


# -- KMS ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("grants", "key_policy", "expected"),
    [
        (["s3:GetObject", "kms:Decrypt"], None, ALLOW),
        (["s3:GetObject"], None, IMPLICIT),
        (
            ["s3:GetObject"],
            policy(allow("kms:Decrypt", Principal={"AWS": f"arn:aws:iam::{B}:user/u"})),
            ALLOW,
        ),
        (
            ["s3:GetObject", "kms:Decrypt"],
            policy(allow("kms:*", Principal={"AWS": f"arn:aws:iam::{B}:role/other"})),
            IMPLICIT,
        ),
        (
            ["s3:GetObject", "kms:Decrypt"],
            policy(allow("kms:*", Principal={"AWS": B}), deny("kms:Decrypt", Principal="*")),
            DENY,
        ),
    ],
)
def test_encrypted_bucket_needs_the_key(grants: list[str], key_policy: Any, expected: Outcome) -> None:
    b = org()
    key = b.key("k", key_policy)
    bucket = b.bucket("x", encryption={"algorithm": "aws:kms", "kms_key_arn": key})
    assert read(b, b.user("u", inline={"r": policy(allow(grants))}), bucket) is expected


def test_key_condition_on_service_is_satisfied_through_s3() -> None:
    b = org()
    via = {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}
    key = b.key(
        "k", policy(allow("kms:Decrypt", Principal={"AWS": f"arn:aws:iam::{B}:user/u"}, Condition=via))
    )
    bucket = b.bucket("x", encryption={"algorithm": "aws:kms", "kms_key_arn": key})
    assert read(b, b.user("u", inline={"r": READ}), bucket) is ALLOW


def test_unknown_key_is_conditional_and_disabled_key_blocks() -> None:
    b = org()
    user = b.user("u", inline={"r": policy(allow(["s3:GetObject", "kms:Decrypt"]))})
    missing = b.bucket("x", encryption={"algorithm": "aws:kms", "kms_key_arn": b.arn("kms", "key/gone")})
    disabled = b.bucket(
        "y", encryption={"algorithm": "aws:kms", "kms_key_arn": b.key("off", state="Disabled")}
    )
    assert read(b, user, missing) is COND
    assert read(b, user, disabled) is IMPLICIT


def test_aws_managed_key_does_not_work_across_accounts() -> None:
    b = org()
    key = b.key("aws-s3", manager="AWS")
    own = b.user("own", inline={"r": READ})
    b.use(A)
    other = b.user("other", inline={"r": READ})
    b.use(B)
    grant = policy(allow("s3:GetObject", "arn:aws:s3:::x/*", Principal={"AWS": other}))
    bucket = b.bucket("x", policy=grant, encryption={"algorithm": "aws:kms", "kms_key_arn": key})
    assert read(b, own, bucket) is ALLOW
    assert read(b, other, bucket) is IMPLICIT


# -- S3 Block Public Access -------------------------------------------------------

PUBLIC = policy(allow("s3:GetObject", "arn:aws:s3:::x/*", Principal="*"))


@pytest.mark.parametrize(
    ("bucket_block", "account_block", "expected"),
    [(OPEN, None, ALLOW), (None, None, ALLOW), (CLOSED, None, IMPLICIT), (OPEN, CLOSED, IMPLICIT)],
)
def test_block_public_access_combines_bucket_and_account(
    bucket_block: Any, account_block: Any, expected: Outcome
) -> None:
    b = org()
    b.find(b.arn("iam", "root")).config["s3_public_access_block"] = account_block
    assert read(b, "anonymous", b.bucket("x", policy=PUBLIC, public_access_block=bucket_block)) is expected


def test_restrict_public_buckets_also_stops_named_outside_accounts_when_the_policy_is_public() -> None:
    """AWS documents this for the bucket with a public and a non-public statement."""
    b = org()
    b.use(A)
    other = b.user("other", inline={"r": READ})
    b.use(B)
    own = b.user("own", inline={"r": READ})
    named = allow("s3:GetObject", "arn:aws:s3:::x/*", Principal={"AWS": other})
    mixed = b.bucket("x", policy=policy(*PUBLIC["Statement"], named), public_access_block=CLOSED)
    assert read(b, other, mixed) is IMPLICIT
    assert read(b, own, mixed) is ALLOW
    b.find(mixed).config["policy"] = policy(named)
    assert read(b, other, mixed) is ALLOW


def test_unreadable_block_setting_is_conditional() -> None:
    b = org()
    bucket = b.bucket("x", policy=PUBLIC, public_access_block=OPEN)
    b.snapshot.assets = [a for a in b.snapshot.assets if a.type != "aws.account"]
    assert read(b, "anonymous", bucket) is COND


def test_unreadable_bucket_policy_is_conditional() -> None:
    b = org()
    bucket = b.bucket("x", unknown={"policy": "AccessDenied"})
    assert read(b, b.user("u", inline={"r": READ}), bucket) is COND


def test_string_parameter_needs_no_key_but_secure_string_does() -> None:
    b = org()
    user = b.user("u", inline={"r": policy(allow("ssm:GetParameter"))})
    key = b.key("k")
    assert read(b, user, b.parameter("plain", "String", kms_key_arn=key)) is ALLOW
    assert read(b, user, b.parameter("secure", kms_key_arn=key)) is IMPLICIT
