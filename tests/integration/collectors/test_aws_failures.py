"""Every read the collector makes is refused once; the result must be "unknown", never "fine"."""

from __future__ import annotations

import pytest

from analyzers.checks import CHECKS, CheckContext, Status, run_checks
from analyzers.model import SnapshotIndex
from tests.integration.collectors.lab import collect, refuse

LISTINGS = [
    ("DescribeInstances", "aws.ec2.instance"),
    ("DescribeSecurityGroups", "aws.ec2.security_group"),
    ("DescribeVpcs", "aws.ec2.vpc"),
    ("DescribeSubnets", "aws.ec2.subnet"),
    ("DescribeRouteTables", "aws.ec2.route_table"),
    ("DescribeInternetGateways", "aws.ec2.internet_gateway"),
    ("DescribeNetworkAcls", "aws.ec2.network_acl"),
    ("DescribeVolumes", "aws.ec2.volume"),
    ("DescribeSnapshots", "aws.ec2.snapshot"),
    ("DescribeLoadBalancers", "aws.elbv2.load_balancer"),
    ("DescribeDBInstances", "aws.rds.instance"),
    ("ListFunctions", "aws.lambda.function"),
    ("DescribeStacks", "aws.cloudformation.stack"),
    ("ListProjects", "aws.codebuild.project"),
    ("ListKeys", "aws.kms.key"),
    ("ListSecrets", "aws.secretsmanager.secret"),
    ("DescribeParameters", "aws.ssm.parameter"),
    ("ListBuckets", "aws.s3.bucket"),
    ("DescribeTrails", "aws.cloudtrail.trail"),
    ("ListDetectors", "aws.guardduty.detector"),
    ("DescribeConfigurationRecorders", "aws.config.recorder"),
    ("ListOpenIDConnectProviders", "aws.iam.oidc_provider"),
    ("GetAccountAuthorizationDetails", "aws.iam.role"),
]


@pytest.mark.parametrize(("operation", "asset_type"), LISTINGS)
def test_refused_listing_is_a_gap_and_never_a_pass(
    shared_lab: dict[str, str], monkeypatch: pytest.MonkeyPatch, operation: str, asset_type: str
) -> None:
    refuse(monkeypatch, operation)
    snapshot = collect()
    assert not [a for a in snapshot.assets if a.type == asset_type]
    gap = next(g for g in snapshot.gaps if g.operation == operation)
    assert gap.code == "AccessDenied" and asset_type in gap.asset_types
    affected = [
        r
        for r in run_checks(CheckContext(SnapshotIndex(snapshot)))
        if r.check_id in CHECKS_OF.get(asset_type, ())
    ]
    assert affected or asset_type not in CHECKS_OF
    assert all(r.status is Status.UNKNOWN for r in affected)


def _checks_of() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for item in CHECKS.values():
        for asset_type in (item.asset_type, *item.needs_types):
            out.setdefault(asset_type, set()).add(item.id)
    return out


CHECKS_OF = _checks_of()

FIELDS = [
    ("GetLoginProfile", "aws.iam.user", "password_enabled"),
    ("ListMFADevices", "aws.iam.user", "mfa_devices"),
    ("ListAccessKeys", "aws.iam.user", "access_keys"),
    ("GetAccessKeyLastUsed", "aws.iam.user", "access_keys"),
    ("GetAccountSummary", "aws.account", "root_mfa"),
    ("GetAccountSummary", "aws.account", "root_access_keys"),
    ("GetAccountPasswordPolicy", "aws.account", "password_policy"),
    ("GetPublicAccessBlock", "aws.account", "s3_public_access_block"),
    ("GetPublicAccessBlock", "aws.s3.bucket", "public_access_block"),
    ("GetBucketPolicy", "aws.s3.bucket", "policy"),
    ("GetBucketAcl", "aws.s3.bucket", "acl_grants"),
    ("GetBucketEncryption", "aws.s3.bucket", "encryption"),
    ("GetBucketVersioning", "aws.s3.bucket", "versioning"),
    ("GetBucketLogging", "aws.s3.bucket", "logging"),
    ("GetBucketOwnershipControls", "aws.s3.bucket", "object_ownership"),
    ("GetBucketTagging", "aws.s3.bucket", "tags"),
    ("GetKeyPolicy", "aws.kms.key", "policy"),
    ("GetKeyRotationStatus", "aws.kms.key", "rotation_enabled"),
    ("DescribeKey", "aws.kms.key", "manager"),
    ("DescribeKey", "aws.kms.key", "state"),
    ("GetResourcePolicy", "aws.secretsmanager.secret", "policy"),
    ("GetPolicy", "aws.lambda.function", "policy"),
    ("GetFunctionUrlConfig", "aws.lambda.function", "function_url"),
    ("DescribeListeners", "aws.elbv2.load_balancer", "listeners"),
    ("DescribeTargetGroups", "aws.elbv2.load_balancer", "targets"),
    ("DescribeTargetHealth", "aws.elbv2.load_balancer", "targets"),
    ("DescribeLoadBalancerAttributes", "aws.elbv2.load_balancer", "access_logs"),
    ("DescribeInstanceInformation", "aws.ec2.instance", "ssm_managed"),
    ("DescribeFlowLogs", "aws.ec2.vpc", "flow_logs"),
    ("GetEbsEncryptionByDefault", "aws.ec2.region_settings", "ebs_encryption_by_default"),
    ("GetTrailStatus", "aws.cloudtrail.trail", "logging"),
    ("GetDetector", "aws.guardduty.detector", "enabled"),
    ("DescribeConfigurationRecorderStatus", "aws.config.recorder", "recording"),
    ("GetOpenIDConnectProvider", "aws.iam.oidc_provider", "client_ids"),
    ("GenerateServiceLastAccessedDetails", "aws.iam.role", "last_accessed"),
    ("GetServiceLastAccessedDetails", "aws.iam.role", "last_accessed"),
]


@pytest.mark.parametrize(("operation", "asset_type", "field"), FIELDS)
def test_refused_attribute_is_unknown(
    shared_lab: dict[str, str], monkeypatch: pytest.MonkeyPatch, operation: str, asset_type: str, field: str
) -> None:
    refuse(monkeypatch, operation)
    snapshot = collect(last_accessed=True)
    assets = [a for a in snapshot.assets if a.type == asset_type]
    relevant = [a for a in assets if field in a.unknown]
    assert relevant and all(a.is_unknown(field) and field not in a.config for a in relevant)
    # Rotation is not read for AWS managed keys, and one user has no access key to look up.
    if operation not in ("GetKeyRotationStatus", "GetAccessKeyLastUsed"):
        assert len(relevant) == len(assets)
    assert any(g.operation == operation for g in snapshot.gaps)
