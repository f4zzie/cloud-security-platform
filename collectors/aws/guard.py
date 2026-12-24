"""Read-only enforcement for every AWS client this product creates.

``READ_OPERATIONS`` is the complete list of API operations the collector may call, with the
IAM action each one needs. The guard is attached to botocore and rejects anything else
before a request is signed or sent, so a programming error cannot change an account.

Operations that read secrets or customer data are left out on purpose, although they are
technically reads: see ``DATA_OPERATIONS``.
"""

from __future__ import annotations

from typing import Any

import botocore.session

READ_OPERATIONS: dict[str, dict[str, str]] = {
    "sts": {"GetCallerIdentity": "sts:GetCallerIdentity"},
    "iam": {
        "GetAccountAuthorizationDetails": "iam:GetAccountAuthorizationDetails",
        "GetAccountSummary": "iam:GetAccountSummary",
        "GetAccountPasswordPolicy": "iam:GetAccountPasswordPolicy",
        "ListAccessKeys": "iam:ListAccessKeys",
        "GetAccessKeyLastUsed": "iam:GetAccessKeyLastUsed",
        "ListMFADevices": "iam:ListMFADevices",
        "GetLoginProfile": "iam:GetLoginProfile",
        "ListOpenIDConnectProviders": "iam:ListOpenIDConnectProviders",
        "GetOpenIDConnectProvider": "iam:GetOpenIDConnectProvider",
        "GenerateServiceLastAccessedDetails": "iam:GenerateServiceLastAccessedDetails",
        "GetServiceLastAccessedDetails": "iam:GetServiceLastAccessedDetails",
    },
    "ec2": {
        "DescribeRegions": "ec2:DescribeRegions",
        "DescribeInstances": "ec2:DescribeInstances",
        "DescribeSecurityGroups": "ec2:DescribeSecurityGroups",
        "DescribeVpcs": "ec2:DescribeVpcs",
        "DescribeSubnets": "ec2:DescribeSubnets",
        "DescribeRouteTables": "ec2:DescribeRouteTables",
        "DescribeInternetGateways": "ec2:DescribeInternetGateways",
        "DescribeNetworkAcls": "ec2:DescribeNetworkAcls",
        "DescribeVolumes": "ec2:DescribeVolumes",
        "DescribeSnapshots": "ec2:DescribeSnapshots",
        "DescribeFlowLogs": "ec2:DescribeFlowLogs",
        "GetEbsEncryptionByDefault": "ec2:GetEbsEncryptionByDefault",
    },
    "elbv2": {
        "DescribeLoadBalancers": "elasticloadbalancing:DescribeLoadBalancers",
        "DescribeListeners": "elasticloadbalancing:DescribeListeners",
        "DescribeTargetGroups": "elasticloadbalancing:DescribeTargetGroups",
        "DescribeTargetHealth": "elasticloadbalancing:DescribeTargetHealth",
        "DescribeLoadBalancerAttributes": "elasticloadbalancing:DescribeLoadBalancerAttributes",
    },
    "s3": {
        "ListBuckets": "s3:ListAllMyBuckets",
        "GetBucketLocation": "s3:GetBucketLocation",
        "GetBucketPolicy": "s3:GetBucketPolicy",
        "GetBucketAcl": "s3:GetBucketAcl",
        "GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock",
        "GetBucketEncryption": "s3:GetEncryptionConfiguration",
        "GetBucketVersioning": "s3:GetBucketVersioning",
        "GetBucketLogging": "s3:GetBucketLogging",
        "GetBucketOwnershipControls": "s3:GetBucketOwnershipControls",
        "GetBucketTagging": "s3:GetBucketTagging",
    },
    "s3control": {"GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock"},
    "rds": {"DescribeDBInstances": "rds:DescribeDBInstances"},
    "lambda": {
        "ListFunctions": "lambda:ListFunctions",
        "GetPolicy": "lambda:GetPolicy",
        "GetFunctionUrlConfig": "lambda:GetFunctionUrlConfig",
        "ListTags": "lambda:ListTags",
    },
    "kms": {
        "ListKeys": "kms:ListKeys",
        "DescribeKey": "kms:DescribeKey",
        "GetKeyPolicy": "kms:GetKeyPolicy",
        "GetKeyRotationStatus": "kms:GetKeyRotationStatus",
        "ListAliases": "kms:ListAliases",
        "ListResourceTags": "kms:ListResourceTags",
    },
    "secretsmanager": {
        "ListSecrets": "secretsmanager:ListSecrets",
        "GetResourcePolicy": "secretsmanager:GetResourcePolicy",
    },
    "ssm": {
        "DescribeParameters": "ssm:DescribeParameters",
        "DescribeInstanceInformation": "ssm:DescribeInstanceInformation",
        "ListTagsForResource": "ssm:ListTagsForResource",
    },
    # Both answers can hold values of parameters and variables. The collector keeps names and roles.
    "cloudformation": {"DescribeStacks": "cloudformation:DescribeStacks"},
    "codebuild": {
        "ListProjects": "codebuild:ListProjects",
        "BatchGetProjects": "codebuild:BatchGetProjects",
    },
    "cloudtrail": {
        "DescribeTrails": "cloudtrail:DescribeTrails",
        "GetTrailStatus": "cloudtrail:GetTrailStatus",
    },
    "guardduty": {"ListDetectors": "guardduty:ListDetectors", "GetDetector": "guardduty:GetDetector"},
    "config": {
        "DescribeConfigurationRecorders": "config:DescribeConfigurationRecorders",
        "DescribeConfigurationRecorderStatus": "config:DescribeConfigurationRecorderStatus",
    },
    "organizations": {
        "DescribeOrganization": "organizations:DescribeOrganization",
        "ListRoots": "organizations:ListRoots",
        "ListParents": "organizations:ListParents",
        "ListPoliciesForTarget": "organizations:ListPoliciesForTarget",
        "DescribePolicy": "organizations:DescribePolicy",
    },
}

READ_VERBS = ("Get", "List", "Describe")
# Starts a report inside IAM about past use. It changes no resource and grants nothing; AWS
# lists its access level as "Read".
# BatchGetProjects is a read whose name begins with another word.
READ_EXCEPTIONS = frozenset(
    {("iam", "GenerateServiceLastAccessedDetails"), ("codebuild", "BatchGetProjects")}
)

# Reads that would return secrets or customer data. They must never join the list above.
DATA_OPERATIONS = frozenset(
    {
        ("s3", "GetObject"),
        ("secretsmanager", "GetSecretValue"),
        ("secretsmanager", "BatchGetSecretValue"),
        ("ssm", "GetParameter"),
        ("ssm", "GetParameters"),
        ("ssm", "GetParametersByPath"),
        ("ssm", "GetParameterHistory"),
        ("lambda", "GetFunction"),
        ("kms", "Decrypt"),
        ("rds", "DownloadDBLogFilePortion"),
        ("ec2", "GetPasswordData"),
        ("ec2", "DescribeInstanceAttribute"),  # returns user data
        ("ec2", "GetConsoleOutput"),
    }
)


class WriteAttemptBlocked(RuntimeError):
    """An AWS operation outside the read-only allow-list was attempted."""


class ReadOnlyGuard:
    """Rejects operations that are not on the allow-list.

    ``assume_role_arn`` permits ``sts:AssumeRole`` for exactly one role: the scanner role the
    administrator configured. Obtaining that session is the only call that is not a read.
    """

    def __init__(self, assume_role_arn: str | None = None) -> None:
        self.assume_role_arn = assume_role_arn
        self.calls: list[tuple[str, str]] = []

    def check(self, service: str, operation: str, params: dict[str, Any] | None = None) -> None:
        self._judge(service, operation, params or {})
        self.calls.append((service, operation))

    def _judge(self, service: str, operation: str, params: dict[str, Any]) -> None:
        if operation in READ_OPERATIONS.get(service, {}):
            return
        role = self.assume_role_arn
        if role and (service, operation) == ("sts", "AssumeRole") and params.get("RoleArn") == role:
            return
        raise WriteAttemptBlocked(f"{service}:{operation} is not on the read-only allow-list")

    def attach(self, session: botocore.session.Session) -> None:
        # Fires for every client operation, before parameters are serialised.
        session.register("provide-client-params", self._on_params, unique_id="cspm-read-only")
        # Second barrier right before the request leaves, also for calls made by other means.
        session.register("before-call", self._on_call, unique_id="cspm-read-only-call")

    def _on_params(self, params: dict[str, Any], model: Any, **_: Any) -> None:
        self.check(_service(model), model.name, params)

    def _on_call(self, model: Any, params: dict[str, Any], **_: Any) -> None:
        service, operation = _service(model), model.name
        body = params.get("body")
        self._judge(service, operation, body if isinstance(body, dict) else {})


# Service ids as botocore names them, mapped to the client names used above.
_CLIENT_NAMES = {
    "elastic load balancing v2": "elbv2",
    "s3 control": "s3control",
    "secrets manager": "secretsmanager",
    "config service": "config",
}


def _service(model: Any) -> str:
    name = str(model.service_model.service_id).lower()
    return _CLIENT_NAMES.get(name, name)


def scanner_policy() -> dict[str, Any]:
    """The least-privilege policy for the scanner role, derived from the allow-list."""
    actions = sorted({action for operations in READ_OPERATIONS.values() for action in operations.values()})
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "CspmReadConfiguration", "Effect": "Allow", "Action": actions, "Resource": "*"}
        ],
    }
