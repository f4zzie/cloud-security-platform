"""Condition semantics, one row per documented rule (IAM User Guide, condition operators)."""

from __future__ import annotations

import pytest

from analyzers.iam.conditions import evaluate_block, evaluate_condition
from analyzers.iam.context import Context
from analyzers.iam.tri import Tri, all3

T, F, U = Tri.TRUE, Tri.FALSE, Tri.UNKNOWN

CTX = Context(
    {
        "aws:username": "alice",
        "aws:PrincipalTag/team": "red",
        "aws:PrincipalTag/star": "*",
        "aws:SourceIp": "203.0.113.9",
        "aws:SecureTransport": "true",
        "aws:PrincipalArn": "arn:aws:iam::111111111111:role/app/web",
        "aws:CurrentTime": "2026-06-15T12:00:00Z",
        "aws:EpochTime": "1781524800",
        "s3:max-keys": "10",
        "aws:TagKeys": ["env", "team"],
        "one:multi": ["env"],
        "empty:multi": [],
        "bin:key": "QmluYXJ5",
    },
    absent=["aws:MultiFactorAuthPresent", "aws:SourceVpce"],
    absent_prefixes=["aws:PrincipalTag/"],
)

CASES = [
    # String operators
    ("StringEquals", "aws:username", "alice", T),
    ("StringEquals", "aws:username", "Alice", F),
    ("StringEquals", "aws:username", ["bob", "alice"], T),
    ("StringEquals", "aws:username", "ali*", F),
    ("StringNotEquals", "aws:username", "bob", T),
    ("StringNotEquals", "aws:username", ["bob", "alice"], F),
    ("StringEqualsIgnoreCase", "aws:username", "ALICE", T),
    ("StringNotEqualsIgnoreCase", "aws:username", "ALICE", F),
    ("StringLike", "aws:username", "ali*", T),
    ("StringLike", "aws:username", "al?ce", T),
    ("StringLike", "aws:username", "ALI*", F),
    ("StringNotLike", "aws:username", "ali*", F),
    ("StringNotLike", "aws:username", "bo*", T),
    # Condition keys are case-insensitive, operator names too
    ("StringEquals", "AWS:UserName", "alice", T),
    ("stringequals", "aws:username", "alice", T),
    # Absent key: positive operators are false, negated ones true
    ("StringEquals", "aws:SourceVpce", "vpce-1", F),
    ("StringLike", "aws:SourceVpce", "*", F),
    ("StringNotEquals", "aws:SourceVpce", "vpce-1", T),
    ("StringNotLike", "aws:SourceVpce", "vpce-*", T),
    ("ArnNotEquals", "aws:SourceVpce", "arn:aws:iam::1:role/x", T),
    ("ArnLike", "aws:SourceVpce", "arn:aws:iam::1:role/x", F),
    ("NotIpAddress", "aws:SourceVpce", "10.0.0.0/8", T),
    ("Bool", "aws:MultiFactorAuthPresent", "true", F),
    ("Bool", "aws:MultiFactorAuthPresent", "false", F),
    ("StringEquals", "aws:PrincipalTag/none", "x", F),
    # IfExists
    ("StringEqualsIfExists", "aws:SourceVpce", "vpce-1", T),
    ("StringEqualsIfExists", "aws:username", "bob", F),
    ("StringNotEqualsIfExists", "aws:SourceVpce", "vpce-1", T),
    ("BoolIfExists", "aws:MultiFactorAuthPresent", "false", T),
    ("BoolIfExists", "aws:MultiFactorAuthPresent", "true", T),
    # Null
    ("Null", "aws:SourceVpce", "true", T),
    ("Null", "aws:SourceVpce", "false", F),
    ("Null", "aws:username", "false", T),
    ("Null", "aws:username", "true", F),
    ("Null", "empty:multi", "true", T),
    ("Null", "aws:username", False, T),
    # Bool, also given as a JSON boolean
    ("Bool", "aws:SecureTransport", "false", F),
    ("Bool", "aws:SecureTransport", True, T),
    # Numeric
    ("NumericEquals", "s3:max-keys", "10", T),
    ("NumericNotEquals", "s3:max-keys", 10, F),
    ("NumericLessThan", "s3:max-keys", "10", F),
    ("NumericLessThanEquals", "s3:max-keys", "10", T),
    ("NumericGreaterThan", "s3:max-keys", "9.5", T),
    ("NumericGreaterThanEquals", "s3:max-keys", "11", F),
    ("NumericEquals", "aws:username", "10", F),
    # Dates, ISO 8601 and epoch
    ("DateGreaterThan", "aws:CurrentTime", "2026-01-01T00:00:00Z", T),
    ("DateLessThan", "aws:CurrentTime", "2026-01-01T00:00:00Z", F),
    ("DateLessThanEquals", "aws:CurrentTime", "2026-06-15T12:00:00Z", T),
    ("DateGreaterThanEquals", "aws:CurrentTime", "2027", F),
    ("DateEquals", "aws:EpochTime", "1781524800", T),
    ("DateNotEquals", "aws:EpochTime", "1781524800", F),
    ("DateGreaterThan", "aws:EpochTime", "2026-06", T),
    # IP addresses
    ("IpAddress", "aws:SourceIp", "203.0.113.0/24", T),
    ("IpAddress", "aws:SourceIp", "203.0.113.9", T),
    ("IpAddress", "aws:SourceIp", ["10.0.0.0/8", "192.168.0.0/16"], F),
    ("NotIpAddress", "aws:SourceIp", "203.0.113.0/24", F),
    ("NotIpAddress", "aws:SourceIp", "10.0.0.0/8", T),
    ("IpAddress", "aws:SourceIp", "2001:db8::/32", F),
    # ARNs compare segment by segment; ArnEquals and ArnLike are identical
    ("ArnEquals", "aws:PrincipalArn", "arn:aws:iam::111111111111:role/app/*", T),
    ("ArnLike", "aws:PrincipalArn", "arn:aws:iam::*:role/app/web", T),
    ("ArnLike", "aws:PrincipalArn", "arn:aws:iam::222222222222:role/*", F),
    ("ArnLike", "aws:PrincipalArn", "arn:*", F),
    ("ArnNotLike", "aws:PrincipalArn", "arn:aws:iam::111111111111:role/app/*", F),
    ("ArnNotEquals", "aws:PrincipalArn", "arn:aws:iam::111111111111:role/other", T),
    ("BinaryEquals", "bin:key", "QmluYXJ5", T),
    ("BinaryEquals", "bin:key", "b3RoZXI=", F),
    # Set operators
    ("ForAllValues:StringEquals", "aws:TagKeys", ["env", "team", "cost"], T),
    ("ForAllValues:StringEquals", "aws:TagKeys", ["env"], F),
    ("ForAnyValue:StringEquals", "aws:TagKeys", ["env"], T),
    ("ForAnyValue:StringEquals", "aws:TagKeys", ["dept"], F),
    ("ForAnyValue:StringNotEquals", "aws:TagKeys", ["env"], T),
    ("ForAllValues:StringNotEquals", "aws:TagKeys", ["env"], F),
    ("ForAllValues:StringNotEquals", "aws:TagKeys", ["dept"], T),
    ("ForAllValues:StringLike", "aws:TagKeys", ["e*", "t*"], T),
    ("ForAllValues:StringEquals", "aws:SourceVpce", ["x"], T),
    ("ForAnyValue:StringEquals", "aws:SourceVpce", ["x"], F),
    ("ForAllValues:StringEquals", "empty:multi", ["x"], T),
    ("ForAnyValue:StringEquals", "empty:multi", ["x"], F),
    ("StringEquals", "one:multi", "env", T),
    ("StringEquals", "aws:TagKeys", "env", U),
    # Policy variables
    ("StringEquals", "aws:PrincipalTag/team", "${aws:PrincipalTag/team}", T),
    ("StringEquals", "aws:username", "${aws:PrincipalTag/none}", F),
    ("StringNotEquals", "aws:username", "${aws:PrincipalTag/none}", T),
    ("StringEquals", "aws:username", "${aws:PrincipalTag/none, 'alice'}", T),
    ("StringLike", "aws:username", "${aws:PrincipalTag/star}", F),
    ("StringEquals", "aws:username", "${aws:SourceAccount}", U),
    ("StringNotEquals", "aws:username", "${aws:SourceAccount}", U),
    # Unknown keys stay unknown for every operator
    ("StringEquals", "sts:ExternalId", "abc", U),
    ("StringNotEquals", "sts:ExternalId", "abc", U),
    ("StringEqualsIfExists", "sts:ExternalId", "abc", U),
    ("ForAllValues:StringEquals", "sts:ExternalId", "abc", U),
    ("ForAnyValue:StringEquals", "sts:ExternalId", "abc", U),
    ("Null", "sts:ExternalId", "true", U),
    ("NoSuchOperator", "aws:username", "alice", U),
]


@pytest.mark.parametrize(("operator", "key", "values", "expected"), CASES)
def test_operator(operator: str, key: str, values: object, expected: Tri) -> None:
    assert evaluate_condition(operator, key, values, CTX).result is expected


def test_operators_and_keys_are_anded() -> None:
    block = {"StringEquals": {"aws:username": "alice"}, "Bool": {"aws:SecureTransport": "false"}}
    assert all3(r.result for r in evaluate_block(block, CTX)) is F


def test_false_beats_unknown_and_unknown_beats_true() -> None:
    unknown_true = {"StringEquals": {"aws:username": "alice", "sts:ExternalId": "x"}}
    unknown_false = {"StringEquals": {"aws:username": "bob", "sts:ExternalId": "x"}}
    assert all3(r.result for r in evaluate_block(unknown_true, CTX)) is U
    assert all3(r.result for r in evaluate_block(unknown_false, CTX)) is F


def test_variables_are_literal_in_old_policy_version() -> None:
    result = evaluate_condition("StringEquals", "aws:username", "${aws:username}", CTX, variables=False)
    assert result.result is F


def test_malformed_condition_is_unknown_not_true() -> None:
    assert evaluate_block({"StringEquals": "oops"}, CTX)[0].result is U


def test_tri_refuses_implicit_truth() -> None:
    with pytest.raises(TypeError):
        bool(U)
