"""Table-driven evaluation tests derived from AWS's documented logic.

Sources (IAM User Guide unless noted): "How AWS enforcement code logic evaluates
requests", "Cross-account policy evaluation logic", "NotPrincipal", "Resource",
"Permissions boundaries"; Organizations User Guide "SCP evaluation" and "Resource
control policies"; KMS Developer Guide "Default key policy".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from analyzers.iam.context import Context
from analyzers.iam.evaluator import Decision, Outcome, Principal, Request, evaluate
from analyzers.iam.patterns import patterns_intersect, resource_match
from analyzers.iam.policy import Policy, PolicyError, parse_policy

A, B = "111111111111", "222222222222"
USER = f"arn:aws:iam::{A}:user/alice"
ROLE = f"arn:aws:iam::{A}:role/app"
SESSION = f"arn:aws:sts::{A}:assumed-role/app/s1"
BUCKET = "arn:aws:s3:::data"
OBJ = "arn:aws:s3:::data/reports/q1.csv"
KEY = f"arn:aws:kms:us-east-1:{A}:key/k1"
KEY_B = f"arn:aws:kms:us-east-1:{B}:key/k1"
TARGET = f"arn:aws:iam::{A}:role/target"
TARGET_B = f"arn:aws:iam::{B}:role/target"

ALLOW, COND = Outcome.ALLOW, Outcome.CONDITIONAL
DENY, IMPLICIT = Outcome.EXPLICIT_DENY, Outcome.IMPLICIT_DENY


def st(
    effect: str = "Allow", action: Any = "s3:GetObject", resource: Any = "*", **extra: Any
) -> dict[str, Any]:
    out: dict[str, Any] = {"Effect": effect, "Action": action, "Resource": resource}
    for key, value in extra.items():
        out[key] = value
        if key in ("NotAction", "NotResource"):
            out.pop(key[3:], None)
    return out


def doc(*statements: dict[str, Any], version: str | None = "2012-10-17") -> dict[str, Any]:
    out: dict[str, Any] = {"Statement": list(statements)}
    return {**out, "Version": version} if version else out


def pol(*statements: dict[str, Any], **kwargs: Any) -> Policy:
    return parse_policy(doc(*statements, **kwargs))


FULL = pol(st(action="*"))
ALLOW_S3 = pol(st(action="s3:*"))
NOTHING = pol(st(action="logs:*"))
DENY_S3 = pol(st("Deny", "s3:*"))
UNKNOWN_COND = {"StringEquals": {"aws:SourceVpce": "vpce-1"}}


def rp(
    principal: Any, effect: str = "Allow", action: Any = "s3:GetObject", resource: Any = "*", **kw: Any
) -> Policy:
    return pol(st(effect, action, resource, Principal=principal, **kw))


def trust(principal: Any, action: str = "sts:AssumeRole", **kw: Any) -> Policy:
    return pol({"Effect": "Allow", "Action": action, "Principal": principal, **kw})


@dataclass
class Case:
    name: str
    expected: Outcome
    kind: Any = "user"
    identity: list[Policy | None] = field(default_factory=list)
    boundary: Policy | None = None
    has_boundary: bool | None = None
    session: list[Policy | None] = field(default_factory=list)
    session_arn: str | None = None
    scps: list[list[Policy | None]] | None = field(default_factory=list)
    rcps: list[list[Policy | None]] | None = field(default_factory=list)
    policy: Policy | None = None
    policy_unknown: bool = False
    action: str = "s3:GetObject"
    resource: str = OBJ
    account: str = A
    slr: bool = False
    principal_id: str | None = None
    context: dict[str, Any] = field(default_factory=dict)
    absent: list[str] = field(default_factory=list)

    def run(self) -> Decision:
        ids = {"user": USER, "role": ROLE, "root": f"arn:aws:iam::{A}:root", "anonymous": "*"}
        principal = Principal(
            kind=self.kind,
            id=self.principal_id or ids.get(self.kind, "ec2.amazonaws.com"),
            account_id=A if self.kind in ("user", "role", "root") else None,
            identity_policies=self.identity,
            boundary=self.boundary,
            has_boundary=self.has_boundary if self.has_boundary is not None else self.boundary is not None,
            session_policies=self.session,
            session_arn=self.session_arn,
            scp_levels=self.scps,
            service_linked=self.slr,
        )
        return evaluate(
            Request(
                principal=principal,
                action=self.action,
                resource=self.resource,
                resource_account=self.account,
                resource_policy=self.policy,
                resource_policy_unknown=self.policy_unknown,
                rcp_levels=self.rcps,
                context=Context(self.context, self.absent, ["aws:PrincipalTag/"]),
            )
        )


C = Case
ROOT_A = {"AWS": f"arn:aws:iam::{A}:root"}

IDENTITY = [
    C("no policy is an implicit deny", IMPLICIT),
    C("identity allow", ALLOW, identity=[ALLOW_S3]),
    C("allow for another action", IMPLICIT, identity=[NOTHING]),
    C("explicit deny beats allow in the same policy", DENY, identity=[pol(st(action="s3:*"), st("Deny"))]),
    C("explicit deny beats allow in another policy", DENY, identity=[FULL, DENY_S3]),
    C("deny for another resource", ALLOW, identity=[pol(st(), st("Deny", resource=f"{BUCKET}/secret/*"))]),
    C("deny for another action", ALLOW, identity=[pol(st(), st("Deny", "s3:PutObject"))]),
    C("action match ignores case", ALLOW, identity=[pol(st(action="S3:getobject"))]),
    C("action wildcard in the middle", ALLOW, identity=[pol(st(action="s3:*Object"))]),
    C("action question mark", ALLOW, identity=[pol(st(action="s3:Get?bject"))]),
    C("action list", ALLOW, identity=[pol(st(action=["s3:ListBucket", "s3:GetObject"]))]),
    C("action prefix must match fully", IMPLICIT, identity=[pol(st(action="s3:GetObjec"))]),
    C("resource is case sensitive", IMPLICIT, identity=[pol(st(resource="arn:aws:s3:::DATA/*"))]),
    C("bucket ARN does not cover objects", IMPLICIT, identity=[pol(st(resource=BUCKET))]),
    C("object wildcard crosses slashes", ALLOW, identity=[pol(st(resource=f"{BUCKET}/*.csv"))]),
    C("object prefix mismatch", IMPLICIT, identity=[pol(st(resource=f"{BUCKET}/public/*"))]),
    C(
        "single statement object",
        ALLOW,
        identity=[parse_policy({"Version": "2012-10-17", "Statement": st()})],
    ),
    C("unreadable identity policy with no allow", COND, identity=[NOTHING, None]),
    C("unreadable identity policy next to an allow may hold a deny", COND, identity=[ALLOW_S3, None]),
    C("unreadable identity policy next to a deny", DENY, identity=[DENY_S3, None]),
    C("root user needs no identity policy", ALLOW, kind="root"),
]

NOT_ELEMENTS = [
    C("NotAction allows what is not listed", ALLOW, identity=[pol(st(NotAction="iam:*"))]),
    C("NotAction excludes what is listed", IMPLICIT, identity=[pol(st(NotAction=["s3:*", "iam:*"]))]),
    C("NotAction deny blocks the rest", DENY, identity=[FULL, pol(st("Deny", NotAction="iam:*"))]),
    C(
        "NotAction deny spares the listed action",
        ALLOW,
        identity=[FULL, pol(st("Deny", NotAction="s3:Get*"))],
    ),
    C("NotAction is not a deny", ALLOW, identity=[pol(st(NotAction="s3:*")), ALLOW_S3]),
    C("NotResource allows other resources", ALLOW, identity=[pol(st(NotResource="arn:aws:s3:::other/*"))]),
    C("NotResource excludes the listed resource", IMPLICIT, identity=[pol(st(NotResource=f"{BUCKET}/*"))]),
    C(
        "NotResource excludes on any match",
        IMPLICIT,
        identity=[pol(st(NotResource=["arn:aws:s3:::x", f"{BUCKET}/*"]))],
    ),
    C("NotResource deny", DENY, identity=[FULL, pol(st("Deny", NotResource="arn:aws:s3:::ok/*"))]),
    C(
        "NotResource deny spares the listed",
        ALLOW,
        identity=[FULL, pol(st("Deny", NotResource=f"{BUCKET}/*"))],
    ),
]

VARIABLES = [
    C(
        "variable in resource",
        ALLOW,
        identity=[pol(st(resource=f"{BUCKET}/${{aws:username}}/*"))],
        resource=f"{BUCKET}/alice/x",
        context={"aws:username": "alice"},
    ),
    C(
        "variable resolves to someone else",
        IMPLICIT,
        identity=[pol(st(resource=f"{BUCKET}/${{aws:username}}/*"))],
        resource=f"{BUCKET}/bob/x",
        context={"aws:username": "alice"},
    ),
    C(
        "absent variable matches nothing",
        IMPLICIT,
        identity=[pol(st(resource=f"{BUCKET}/${{aws:PrincipalTag/t}}/*"))],
    ),
    C(
        "variable default value",
        ALLOW,
        identity=[pol(st(resource=f"{BUCKET}/${{aws:PrincipalTag/t, 'reports'}}/*"))],
    ),
    C("unknown variable is conditional", COND, identity=[pol(st(resource=f"{BUCKET}/${{aws:userid}}/*"))]),
    C(
        "unknown variable that cannot match",
        IMPLICIT,
        identity=[pol(st(resource="arn:aws:s3:::other/${aws:userid}/*"))],
    ),
    C(
        "variables need the 2012-10-17 version",
        IMPLICIT,
        context={"aws:username": "alice"},
        identity=[pol(st(resource=f"{BUCKET}/${{aws:username}}/*"), version="2008-10-17")],
        resource=f"{BUCKET}/alice/x",
    ),
    C(
        "a tag value of * is not a wildcard",
        IMPLICIT,
        context={"aws:PrincipalTag/t": "*"},
        identity=[pol(st(resource=f"{BUCKET}/${{aws:PrincipalTag/t}}/*"))],
    ),
    C("escaped asterisk is literal", IMPLICIT, identity=[pol(st(resource=f"{BUCKET}/${{*}}"))]),
    C(
        "unknown variable in a deny is conditional",
        COND,
        identity=[FULL, pol(st("Deny", resource=f"{BUCKET}/${{aws:userid}}/*"))],
    ),
]

CONDITIONS = [
    C("unknown condition on allow", COND, identity=[pol(st(Condition=UNKNOWN_COND))]),
    C("unknown condition on deny", COND, identity=[FULL, pol(st("Deny", Condition=UNKNOWN_COND))]),
    C("unconditional allow beats a conditional one", ALLOW, identity=[pol(st(Condition=UNKNOWN_COND), st())]),
    C(
        "unconditional deny beats a conditional one",
        DENY,
        identity=[FULL, pol(st("Deny", Condition=UNKNOWN_COND), st("Deny"))],
    ),
    C(
        "false condition on allow",
        IMPLICIT,
        identity=[pol(st(Condition=UNKNOWN_COND))],
        absent=["aws:SourceVpce"],
    ),
    C(
        "false condition on deny",
        ALLOW,
        identity=[FULL, pol(st("Deny", Condition=UNKNOWN_COND))],
        absent=["aws:SourceVpce"],
    ),
    C(
        "true condition on allow",
        ALLOW,
        identity=[pol(st(Condition=UNKNOWN_COND))],
        context={"aws:SourceVpce": "vpce-1"},
    ),
    C("unknown allow plus certain deny", DENY, identity=[pol(st(Condition=UNKNOWN_COND), st("Deny"))]),
    C(
        "MFA deny with BoolIfExists when absent",
        DENY,
        absent=["aws:MultiFactorAuthPresent"],
        identity=[FULL, pol(st("Deny", Condition={"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}))],
    ),
    C(
        "MFA deny with Bool when absent does not fire",
        ALLOW,
        absent=["aws:MultiFactorAuthPresent"],
        identity=[FULL, pol(st("Deny", Condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}}))],
    ),
]

SCPS = [
    C("scp full access at every level", ALLOW, identity=[ALLOW_S3], scps=[[FULL], [FULL], [FULL]]),
    C("scp never grants", IMPLICIT, scps=[[FULL], [FULL]]),
    C("scp level without an allow", IMPLICIT, identity=[ALLOW_S3], scps=[[FULL], [NOTHING], [FULL]]),
    C("scp level with no policies at all", IMPLICIT, identity=[ALLOW_S3], scps=[[FULL], []]),
    C("scp deny at the root", DENY, identity=[ALLOW_S3], scps=[[FULL, DENY_S3], [FULL]]),
    C("scp deny at the account", DENY, identity=[ALLOW_S3], scps=[[FULL], [FULL, DENY_S3]]),
    C("scp denies the member account root user", DENY, kind="root", scps=[[FULL, DENY_S3]]),
    C("scp limits a direct resource policy grant", DENY, policy=rp({"AWS": USER}), scps=[[FULL, DENY_S3]]),
    C("scp allow list limits a resource policy grant", IMPLICIT, policy=rp({"AWS": USER}), scps=[[NOTHING]]),
    C(
        "scp does not affect service-linked roles",
        ALLOW,
        kind="role",
        slr=True,
        identity=[ALLOW_S3],
        scps=[[DENY_S3]],
    ),
    C("scp unreadable", COND, identity=[ALLOW_S3], scps=None),
    C("scp unreadable does not rescue a missing allow", IMPLICIT, scps=None),
    C(
        "scp conditional deny",
        COND,
        identity=[ALLOW_S3],
        scps=[[FULL, pol(st("Deny", "s3:*", Condition=UNKNOWN_COND))]],
    ),
    C(
        "scp of the caller, cross account",
        DENY,
        identity=[ALLOW_S3],
        scps=[[FULL, DENY_S3]],
        account=B,
        policy=rp({"AWS": USER}),
    ),
    C("scp does not apply to anonymous callers", ALLOW, kind="anonymous", policy=rp("*"), scps=[[DENY_S3]]),
]

RCPS = [
    C("rcp full access", ALLOW, identity=[ALLOW_S3], rcps=[[FULL]]),
    C("rcp deny", DENY, identity=[ALLOW_S3], rcps=[[FULL, pol(st("Deny", "s3:*", Principal="*"))]]),
    C(
        "rcp denies outside callers",
        DENY,
        kind="anonymous",
        policy=rp("*"),
        rcps=[[FULL, pol(st("Deny", "s3:*", Principal="*"))]],
    ),
    C(
        "rcp ignores services it does not support",
        ALLOW,
        action="ec2:RunInstances",
        resource="*",
        identity=[FULL],
        rcps=[[pol(st("Deny", "*", Principal="*"))]],
    ),
    C(
        "rcp does not affect service-linked roles",
        ALLOW,
        kind="role",
        slr=True,
        identity=[ALLOW_S3],
        rcps=[[FULL, pol(st("Deny", "s3:*", Principal="*"))]],
    ),
    C(
        "rcp does not affect kms:RetireGrant",
        ALLOW,
        identity=[FULL],
        action="kms:RetireGrant",
        resource=KEY,
        policy=rp(ROOT_A, action="kms:*"),
        rcps=[[pol(st("Deny", "*", Principal="*"))]],
    ),
    C("rcp unreadable", COND, identity=[ALLOW_S3], rcps=None),
    C(
        "rcp org-only perimeter blocks an outsider",
        DENY,
        kind="anonymous",
        policy=rp("*"),
        absent=["aws:PrincipalOrgID"],
        rcps=[
            [
                FULL,
                pol(
                    st(
                        "Deny",
                        "s3:*",
                        Principal="*",
                        Condition={
                            "StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-1"},
                            "BoolIfExists": {"aws:PrincipalIsAWSService": "false"},
                        },
                    )
                ),
            ]
        ],
        context={"aws:PrincipalIsAWSService": "false"},
    ),
]

BOUNDARIES = [
    C("boundary and identity both allow", ALLOW, identity=[ALLOW_S3], boundary=ALLOW_S3),
    C("boundary without allow", IMPLICIT, identity=[ALLOW_S3], boundary=NOTHING),
    C("boundary alone grants nothing", IMPLICIT, boundary=FULL),
    C("boundary explicit deny", DENY, identity=[ALLOW_S3], boundary=pol(st(action="*"), st("Deny", "s3:*"))),
    C("boundary unreadable", COND, identity=[ALLOW_S3], has_boundary=True),
    C(
        "boundary limits a role named in a resource policy",
        IMPLICIT,
        kind="role",
        boundary=NOTHING,
        policy=rp({"AWS": ROLE}),
    ),
    C(
        "boundary does not limit a user named in a resource policy",
        ALLOW,
        boundary=NOTHING,
        policy=rp({"AWS": USER}),
    ),
    C(
        "boundary does not limit a named role session",
        ALLOW,
        kind="role",
        boundary=NOTHING,
        session_arn=SESSION,
        policy=rp({"AWS": SESSION}),
    ),
    C(
        "boundary does not limit a wildcard principal grant",
        ALLOW,
        kind="role",
        boundary=NOTHING,
        policy=rp("*"),
    ),
    C(
        "wildcard with aws:PrincipalArn bypasses the boundary",
        ALLOW,
        kind="role",
        boundary=NOTHING,
        policy=rp("*", Condition={"ArnEquals": {"aws:PrincipalArn": ROLE}}),
        context={"aws:PrincipalArn": ROLE},
    ),
    C(
        "boundary explicit deny beats a resource policy grant",
        DENY,
        boundary=DENY_S3,
        policy=rp({"AWS": USER}),
    ),
    C(
        "boundary limits cross-account requests",
        IMPLICIT,
        identity=[ALLOW_S3],
        boundary=NOTHING,
        account=B,
        policy=rp({"AWS": USER}),
    ),
    C("conditional boundary", COND, identity=[ALLOW_S3], boundary=pol(st(Condition=UNKNOWN_COND))),
]

SESSIONS = [
    C("session policy allows", ALLOW, kind="role", identity=[ALLOW_S3], session=[ALLOW_S3]),
    C("session policy limits", IMPLICIT, kind="role", identity=[ALLOW_S3], session=[NOTHING]),
    C("session policy never grants", IMPLICIT, kind="role", session=[ALLOW_S3]),
    C(
        "session policy limits a role ARN grant",
        IMPLICIT,
        kind="role",
        session=[NOTHING],
        policy=rp({"AWS": ROLE}),
    ),
    C(
        "session policy does not limit a session ARN grant",
        ALLOW,
        kind="role",
        session=[NOTHING],
        session_arn=SESSION,
        policy=rp({"AWS": SESSION}),
    ),
]

SAME_ACCOUNT = [
    C("resource policy alone, user", ALLOW, policy=rp({"AWS": USER})),
    C("resource policy alone, role", ALLOW, kind="role", policy=rp({"AWS": ROLE})),
    C("resource policy naming the account delegates only", IMPLICIT, policy=rp(ROOT_A)),
    C("resource policy naming the account id delegates only", IMPLICIT, policy=rp({"AWS": A})),
    C("resource policy deny beats identity", DENY, identity=[FULL], policy=rp("*", "Deny")),
    C(
        "resource policy silent, identity allows",
        ALLOW,
        identity=[ALLOW_S3],
        policy=rp({"AWS": f"arn:aws:iam::{A}:user/bob"}),
    ),
    C("resource policy for someone else", IMPLICIT, policy=rp({"AWS": f"arn:aws:iam::{A}:user/bob"})),
    C("identity deny beats a resource policy grant", DENY, identity=[DENY_S3], policy=rp({"AWS": USER})),
    C("resource policy unreadable may hold a deny", COND, identity=[ALLOW_S3], policy_unknown=True),
    C(
        "wildcards inside a principal ARN do not match",
        IMPLICIT,
        policy=rp({"AWS": f"arn:aws:iam::{A}:user/*"}),
    ),
    C("AWS star equals star", ALLOW, policy=rp({"AWS": "*"})),
    C("service principal entry does not match a user", IMPLICIT, policy=rp({"Service": "ec2.amazonaws.com"})),
]

CROSS_ACCOUNT = [
    C("both sides allow", ALLOW, identity=[ALLOW_S3], policy=rp({"AWS": USER}), account=B),
    C("resource side only", IMPLICIT, policy=rp({"AWS": USER}), account=B),
    C("identity side only", IMPLICIT, identity=[FULL], account=B),
    C("resource policy names the account", ALLOW, identity=[ALLOW_S3], policy=rp(ROOT_A), account=B),
    C("resource policy names the account id", ALLOW, identity=[ALLOW_S3], policy=rp({"AWS": A}), account=B),
    C(
        "resource policy names another account",
        IMPLICIT,
        identity=[ALLOW_S3],
        policy=rp({"AWS": "333333333333"}),
        account=B,
    ),
    C("wildcard still needs the identity side", IMPLICIT, policy=rp("*"), account=B),
    C("wildcard and identity", ALLOW, identity=[ALLOW_S3], policy=rp("*"), account=B),
    C("identity deny", DENY, identity=[DENY_S3], policy=rp({"AWS": USER}), account=B),
    C(
        "resource deny",
        DENY,
        identity=[ALLOW_S3],
        policy=pol(st(Principal="*"), st("Deny", Principal="*")),
        account=B,
    ),
    C("cross-account resource policy unreadable", COND, identity=[ALLOW_S3], policy_unknown=True, account=B),
    C(
        "unreadable resource policy cannot replace the identity side",
        IMPLICIT,
        policy_unknown=True,
        account=B,
    ),
    C("role, both sides", ALLOW, kind="role", identity=[ALLOW_S3], policy=rp({"AWS": ROLE}), account=B),
    C(
        "AWS worked example: logs bucket denied",
        DENY,
        kind="role",
        account=B,
        action="s3:PutObject",
        resource="arn:aws:s3:::prod-logs/x",
        identity=[
            pol(
                st(action="s3:*Object*", resource="arn:aws:s3:::prod/*"),
                st("Deny", "s3:*", ["arn:aws:s3:::*log*", "arn:aws:s3:::*log*/*"]),
            )
        ],
    ),
    C(
        "AWS worked example: production bucket allowed",
        ALLOW,
        kind="role",
        account=B,
        action="s3:PutObject",
        resource="arn:aws:s3:::prod/x",
        policy=rp({"AWS": ROLE}, action=["s3:GetObject*", "s3:PutObject*"], resource="arn:aws:s3:::prod/*"),
        identity=[
            pol(
                st(action="s3:*Object*", resource="arn:aws:s3:::prod/*"),
                st("Deny", "s3:*", "arn:aws:s3:::*log*"),
            )
        ],
    ),
]

ASSUME = {"action": "sts:AssumeRole", "resource": TARGET}
ASSUME_B = {"action": "sts:AssumeRole", "resource": TARGET_B, "account": B}
ALLOW_STS = pol(st(action="sts:AssumeRole"))
TRUST_KMS = [
    C(
        "identity allow is not enough to assume a role",
        IMPLICIT,
        identity=[FULL],
        policy=trust({"Service": "ec2.amazonaws.com"}),
        **ASSUME,
    ),
    C("trust names the user directly", ALLOW, policy=trust({"AWS": USER}), **ASSUME),
    C(
        "trust names the account, identity allows",
        ALLOW,
        identity=[ALLOW_STS],
        policy=trust(ROOT_A),
        **ASSUME,
    ),
    C("trust names the account, identity silent", IMPLICIT, policy=trust(ROOT_A), **ASSUME),
    C(
        "trust names the account, scp denies",
        DENY,
        identity=[ALLOW_STS],
        policy=trust(ROOT_A),
        scps=[[FULL, pol(st("Deny", "sts:AssumeRole"))]],
        **ASSUME,
    ),
    C("cross-account trust and identity", ALLOW, identity=[ALLOW_STS], policy=trust(ROOT_A), **ASSUME_B),
    C("cross-account trust without identity", IMPLICIT, policy=trust({"AWS": USER}), **ASSUME_B),
    C(
        "trust needs an unknown external id",
        COND,
        identity=[ALLOW_STS],
        **ASSUME_B,
        policy=trust(ROOT_A, Condition={"StringEquals": {"sts:ExternalId": "x"}}),
    ),
    C("trust policy unreadable", COND, identity=[ALLOW_STS], policy_unknown=True, **ASSUME),
    C(
        "service principal in trust",
        ALLOW,
        kind="service",
        policy=trust({"Service": "ec2.amazonaws.com"}),
        **ASSUME,
    ),
    C(
        "another service principal",
        IMPLICIT,
        kind="service",
        policy=trust({"Service": "lambda.amazonaws.com"}),
        **ASSUME,
    ),
    C(
        "federated principal",
        ALLOW,
        kind="federated",
        principal_id="arn:aws:iam::1:oidc-provider/x",
        action="sts:AssumeRoleWithWebIdentity",
        resource=TARGET,
        policy=trust({"Federated": "arn:aws:iam::1:oidc-provider/x"}, "sts:AssumeRoleWithWebIdentity"),
    ),
    C(
        "federated principal with unknown subject",
        COND,
        kind="federated",
        principal_id="arn:aws:iam::1:oidc-provider/x",
        action="sts:AssumeRoleWithWebIdentity",
        resource=TARGET,
        policy=trust(
            {"Federated": "arn:aws:iam::1:oidc-provider/x"},
            "sts:AssumeRoleWithWebIdentity",
            Condition={"StringLike": {"x:sub": "repo:org/*"}},
        ),
    ),
    C(
        "kms key policy enables IAM policies",
        ALLOW,
        identity=[pol(st(action="kms:Decrypt"))],
        action="kms:Decrypt",
        resource=KEY,
        policy=rp(ROOT_A, action="kms:*"),
    ),
    C(
        "kms identity policy without key policy support",
        IMPLICIT,
        identity=[FULL],
        action="kms:Decrypt",
        resource=KEY,
        policy=rp({"AWS": f"arn:aws:iam::{A}:role/admin"}, action="kms:*"),
    ),
    C(
        "kms key policy names the user",
        ALLOW,
        action="kms:Decrypt",
        resource=KEY,
        policy=rp({"AWS": USER}, action="kms:Decrypt"),
    ),
    C(
        "kms account statement does not grant by itself",
        IMPLICIT,
        action="kms:Decrypt",
        resource=KEY,
        policy=rp(ROOT_A, action="kms:*"),
    ),
    C(
        "kms cross account",
        ALLOW,
        identity=[pol(st(action="kms:Decrypt"))],
        action="kms:Decrypt",
        resource=KEY_B,
        account=B,
        policy=rp(ROOT_A, action="kms:Decrypt"),
    ),
    C("kms:ListKeys has no key policy", ALLOW, identity=[FULL], action="kms:ListKeys", resource="*"),
]

PRINCIPALS = [
    C("anonymous with star", ALLOW, kind="anonymous", policy=rp("*")),
    C("anonymous without a policy", IMPLICIT, kind="anonymous"),
    C("anonymous is not an account principal", IMPLICIT, kind="anonymous", policy=rp(ROOT_A)),
    C(
        "anonymous with a deny",
        DENY,
        kind="anonymous",
        policy=pol(st(Principal="*"), st("Deny", Principal="*")),
    ),
    C(
        "anonymous with a source IP condition",
        COND,
        kind="anonymous",
        policy=rp("*", Condition={"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}),
    ),
    C(
        "anonymous outside the organisation",
        IMPLICIT,
        kind="anonymous",
        absent=["aws:PrincipalOrgID"],
        policy=rp("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}}),
    ),
    C(
        "NotPrincipal deny hits everyone else",
        DENY,
        identity=[FULL],
        policy=pol(
            {
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "*",
                "NotPrincipal": {"AWS": f"arn:aws:iam::{A}:user/bob"},
            }
        ),
    ),
    C(
        "NotPrincipal deny spares the named user and account",
        ALLOW,
        identity=[FULL],
        policy=pol(
            {
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "*",
                "NotPrincipal": {"AWS": [USER, f"arn:aws:iam::{A}:root"]},
            }
        ),
    ),
    C(
        "NotPrincipal deny naming the user but not the account",
        COND,
        identity=[FULL],
        policy=pol({"Effect": "Deny", "Action": "s3:*", "Resource": "*", "NotPrincipal": {"AWS": USER}}),
    ),
    C(
        "NotPrincipal deny always hits a principal with a boundary",
        DENY,
        identity=[FULL],
        boundary=FULL,
        policy=pol({"Effect": "Deny", "Action": "s3:*", "Resource": "*", "NotPrincipal": {"AWS": [USER, A]}}),
    ),
]

ALL = [
    *IDENTITY,
    *NOT_ELEMENTS,
    *VARIABLES,
    *CONDITIONS,
    *SCPS,
    *RCPS,
    *BOUNDARIES,
    *SESSIONS,
    *SAME_ACCOUNT,
    *CROSS_ACCOUNT,
    *TRUST_KMS,
    *PRINCIPALS,
]


@pytest.mark.parametrize("case", ALL, ids=lambda c: c.name)
def test_evaluation(case: Case) -> None:
    decision = case.run()
    assert decision.outcome is case.expected, decision.to_dict()
    # A conditional answer must always say what it depends on.
    assert bool(decision.requirements) == (case.expected is COND)


def test_case_names_are_unique() -> None:
    assert len({c.name for c in ALL}) == len(ALL)


REACHABLE = [c for c in ALL if c.expected in (ALLOW, COND) and c.kind in ("user", "role")]


@pytest.mark.parametrize("case", REACHABLE, ids=lambda c: c.name)
def test_explicit_deny_always_wins(case: Case) -> None:
    """Metamorphic: adding an unconditional deny to a readable identity layer blocks IAM principals."""
    case = Case(**{**case.__dict__, "identity": [*case.identity, pol(st("Deny", "*"))]})
    assert case.run().outcome is DENY


@pytest.mark.parametrize("case", [c for c in ALL if not c.scps], ids=lambda c: c.name)
def test_unreadable_scps_never_improve_the_result(case: Case) -> None:
    rank = {DENY: 0, IMPLICIT: 0, COND: 1, ALLOW: 2}
    worse = Case(**{**case.__dict__, "scps": None}).run().outcome
    assert rank[worse] <= rank[case.run().outcome]


@pytest.mark.parametrize(
    ("pattern", "arn", "expected"),
    [
        ("*", "arn:aws:s3:::x", True),
        ("arn:aws:iam::111111111111:role/*", "arn:aws:iam::111111111111:role/a/b", True),
        ("arn:aws:iam::*:role/x", "arn:aws:iam::111111111111:role/x", True),
        ("arn:aws:iam::1*1:role/x", "arn:aws:iam::111111111111:role/x", True),
        ("arn:aws:sqs:us-*-1:1:q", "arn:aws:sqs:us-east-1:1:q", True),
        ("arn:aws:sqs:us-*t-1:1:q", "arn:aws:sqs:us-east:x-1:1:q", False),
        ("arn:aws:s3:::*", "arn:aws:s3:::a/b:c", True),
        ("arn:aws:*", "arn:aws:s3:::a", True),
        ("arn:aws:s3:::a?c", "arn:aws:s3:::abc", True),
        ("arn:aws:s3:::a.c", "arn:aws:s3:::abc", False),
        ("arn:aws:s3:::a[bc]", "arn:aws:s3:::ab", False),
    ],
)
def test_resource_patterns(pattern: str, arn: str, expected: bool) -> None:
    assert resource_match(pattern, arn) is expected


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("a*", "*b", True),
        ("a*c", "abc", True),
        ("a", "b", False),
        ("x/*", "y/*", False),
        ("?x", "ax", True),
        ("", "*", True),
    ],
)
def test_pattern_intersection(a: str, b: str, expected: bool) -> None:
    assert patterns_intersect(a, b) is expected


@pytest.mark.parametrize(
    "document",
    [
        "not json",
        "[]",
        {"Statement": ["x"]},
        {"Statement": {"Effect": "Maybe", "Action": "*"}},
        {"Statement": {"Effect": "Allow"}},
        {"Statement": {"Effect": "Allow", "Action": "a", "NotAction": "b"}},
        {"Statement": {"Effect": "Allow", "Action": "a", "Resource": "*", "NotResource": "b"}},
        {"Statement": {"Effect": "Allow", "Action": 5, "Resource": "*"}},
        {"Statement": {"Effect": "Allow", "Action": "a", "Principal": {"Robot": "x"}}},
        {"Statement": {"Effect": "Allow", "Action": "a", "Principal": "someone"}},
        {"Statement": {"Effect": "Allow", "Action": "a", "Resource": "*", "Condition": "x"}},
    ],
)
def test_malformed_policies_are_rejected(document: Any) -> None:
    with pytest.raises(PolicyError):
        parse_policy(document)


def test_url_encoded_document_is_decoded() -> None:
    policy = parse_policy("%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D")
    assert policy.variables and policy.statements == ()
