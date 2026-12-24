"""What imported scanner findings add to this product's own analysis.

Each imported finding is attached to an asset and compared with the native check that covers the
same question. That gives one of these relations:

* confirms     - both report the problem
* contradicts  - the two disagree; one of them is wrong and a person should look
* fills_gap    - the native check could not decide, the imported result can
* new          - no native check covers it
* unmatched    - the resource is not in the snapshot

Only failing results that no native check covers raise the risk of a path, so that one weakness
is never counted twice. Passing results for detective controls count as compensating controls.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal, Protocol

from analyzers.model import SnapshotIndex

Relation = Literal["confirms", "contradicts", "fills_gap", "new", "unmatched"]

# Prowler check id -> native check id, only where both ask the same question of the same resource.
PROWLER_EQUIVALENT = {
    "iam_root_mfa_enabled": "iam-root-mfa",
    "iam_no_root_access_key": "iam-root-access-key",
    "iam_password_policy_minimum_length_14": "iam-password-length",
    "iam_password_policy_reuse_24": "iam-password-reuse",
    "iam_user_mfa_enabled_console_access": "iam-user-mfa",
    "iam_rotate_access_key_90_days": "iam-access-key-age",
    "iam_user_two_active_access_key": "iam-single-active-key",
    "iam_user_accesskey_unused": "iam-unused-key",
    "iam_customer_attached_policy_no_administrative_privileges": "iam-full-admin-policy",
    "iam_customer_unattached_policy_no_administrative_privileges": "iam-full-admin-policy",
    "iam_role_github_oidc_trust_subject_restricted": "iam-oidc-subject",
    "s3_bucket_public_access": "s3-public-access",
    "s3_bucket_level_public_access_block": "s3-block-public-access",
    "s3_bucket_secure_transport_policy": "s3-tls-only",
    "s3_bucket_default_encryption": "s3-encryption",
    "rds_instance_no_public_access": "rds-public",
    "rds_instance_storage_encrypted": "rds-encryption",
    "rds_instance_minor_version_upgrade_enabled": "rds-auto-upgrade",
    "rds_instance_backup_enabled": "rds-backups",
    "rds_instance_deletion_protection": "rds-deletion-protection",
    "kms_cmk_rotation_enabled": "kms-rotation",
    "kms_key_not_publicly_accessible": "kms-public-policy",
    "secretsmanager_automatic_rotation_enabled": "secret-rotation",
    "secretsmanager_secret_unused": "secret-unused",
    "ec2_instance_imdsv2_enabled": "ec2-imdsv2",
    "ec2_securitygroup_allow_ingress_from_internet_to_all_ports": "ec2-sg-all-traffic",
    "ec2_securitygroup_default_restrict_traffic": "ec2-default-sg",
    "ec2_ebs_volume_encryption": "ec2-volume-encryption",
    "ec2_ebs_public_snapshot": "ec2-public-snapshot",
    "vpc_flow_logs_enabled": "vpc-flow-logs",
    "elbv2_insecure_ssl_ciphers": "elb-tls-policy",
    "elbv2_logging_enabled": "elb-access-logs",
    "awslambda_function_url_public": "lambda-public-url",
    "awslambda_function_not_publicly_accessible": "lambda-public-policy",
    "awslambda_function_using_supported_runtimes": "lambda-runtime",
    "awslambda_function_no_secrets_in_variables": "lambda-secret-env",
    "cloudtrail_log_file_validation_enabled": "cloudtrail-validation",
    "cloudtrail_kms_encryption_enabled": "cloudtrail-kms",
}

# Passing Prowler checks that confirm a detective control for an account.
CONTROLS = {
    "guardduty_is_enabled": "GuardDuty",
    "cloudtrail_multi_region_enabled": "CloudTrail",
    "config_recorder_all_regions_enabled": "AWS Config",
}


class Imported(Protocol):
    """The part of an imported finding that correlation needs."""

    @property
    def source(self) -> str: ...
    @property
    def check_id(self) -> str: ...
    @property
    def title(self) -> str: ...
    @property
    def status(self) -> str: ...
    @property
    def severity(self) -> str: ...
    @property
    def account_id(self) -> str: ...
    @property
    def resource_id(self) -> str: ...
    @property
    def muted(self) -> bool: ...


@dataclass(frozen=True)
class Correlation:
    asset_id: str | None
    native_check: str | None
    relation: Relation
    raises_risk: bool


def match_asset(finding: Imported, index: SnapshotIndex) -> str | None:
    if finding.resource_id in index.assets:
        return finding.resource_id
    root = f"arn:aws:iam::{finding.account_id}:root"
    # Prowler reports account-wide checks with the bare account id or a pseudo ARN of the service.
    if finding.resource_id in (finding.account_id, "") and root in index.assets:
        return root
    return None


def correlate(finding: Imported, index: SnapshotIndex, native: Mapping[tuple[str, str], str]) -> Correlation:
    """``native`` maps (check id, asset id) to the native status."""
    equivalent = PROWLER_EQUIVALENT.get(finding.check_id) if finding.source == "prowler" else None
    asset_id = match_asset(finding, index)
    if asset_id is None:
        return Correlation(None, equivalent, "unmatched", False)
    own = native.get((equivalent, asset_id)) if equivalent else None
    if own is None or finding.status == "manual":
        serious = finding.severity in ("critical", "high") and finding.status == "fail"
        return Correlation(asset_id, None, "new", serious and not finding.muted)
    if own == "unknown":
        raises = finding.status == "fail" and finding.severity in ("critical", "high") and not finding.muted
        return Correlation(asset_id, equivalent, "fills_gap", raises)
    return Correlation(asset_id, equivalent, "confirms" if own == finding.status else "contradicts", False)


def path_context(
    findings: Iterable[tuple[Imported, Correlation]],
) -> tuple[dict[str, list[str]], frozenset[tuple[str, str]]]:
    """Weaknesses per asset and confirmed controls, as ``RiskContext`` takes them.

    A control counts only if no imported result for the same account says it is missing.
    """
    weaknesses: dict[str, list[str]] = {}
    seen: dict[tuple[str, str], set[str]] = {}
    for finding, link in findings:
        if link.raises_risk and link.asset_id:
            label = f"{finding.source}: {finding.title}"
            titles = weaknesses.setdefault(link.asset_id, [])
            if label not in titles:
                titles.append(label)
        control = CONTROLS.get(finding.check_id) if finding.source == "prowler" else None
        if control:
            seen.setdefault((finding.account_id, control), set()).add(finding.status)
    return weaknesses, frozenset(k for k, statuses in seen.items() if statuses == {"pass"})
