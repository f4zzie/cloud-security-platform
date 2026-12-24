"""Storage, database, key and secret checks."""

from __future__ import annotations

import re

from analyzers.checks.framework import CheckContext, Verdict, check, failed, passed, unknown
from analyzers.iam.tri import Tri
from analyzers.model import Asset

S3_GUIDE = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/"
RDS_GUIDE = "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/"
SECRET_NAME = re.compile(r"(password|passwd|secret|token|api_?key|private_?key|credential)", re.IGNORECASE)


@check(
    "s3-public-access", "Bucket contents are not public", "aws.s3.bucket", "high", reads=["policy", "acl_grants", "object_ownership"],
    rationale="Anyone can read or change objects in a public bucket without credentials.",
    remediation="Turn on Block Public Access. Serve public content through CloudFront with origin access control.",
    reference=S3_GUIDE + "access-control-block-public-access.html",
    cli="aws s3api put-public-access-block --bucket <bucket> --public-access-block-configuration "
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
)  # fmt: skip
def public_bucket(asset: Asset, ctx: CheckContext) -> Verdict:
    unknowns: list[str] = []
    for write in (False, True):
        access = ctx.auth.data_access(ctx.auth.anonymous, asset, write)
        verb = "write" if write else "read"
        if access and access.allowed is Tri.TRUE:
            if ctx.classification(asset).sensitivity == "low" and not write:
                return passed("public on purpose: the bucket is classified as public data")
            return failed(f"anyone can {verb} objects", decision=access.decision.to_dict())
        if access and access.allowed is Tri.UNKNOWN:
            unknowns.extend(access.decision.requirements)
    public = [g for g in asset.config["acl_grants"] if g["grantee"] in ("AllUsers", "AuthenticatedUsers")]
    if public and asset.config["object_ownership"] != "BucketOwnerEnforced":
        ignored = ctx.auth.public_access_block(asset, "ignore_public_acls")
        if ignored is Tri.FALSE:
            return failed("the bucket ACL grants access to everyone", grants=public)
        if ignored is Tri.UNKNOWN:
            unknowns.append("public ACLs may be ignored by Block Public Access, which could not be read")
    if unknowns:
        return unknown("public access depends on conditions", requirements=unknowns)
    return passed("no public access")


@check(
    "s3-block-public-access", "S3 Block Public Access is fully enabled", "aws.s3.bucket", "medium", reads=["public_access_block"],
    cis="2.1.4", rationale="Block Public Access stops a later policy or ACL mistake from exposing data.",
    remediation="Enable all four settings for the bucket, or for the whole account.",
    reference=S3_GUIDE + "access-control-block-public-access.html",
    cli="aws s3api put-public-access-block --bucket <bucket> --public-access-block-configuration "
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
    terraform='resource "aws_s3_bucket_public_access_block" "this" {\n  bucket                  = aws_s3_bucket.this.id\n'
    "  block_public_acls       = true\n  ignore_public_acls      = true\n  block_public_policy     = true\n"
    "  restrict_public_buckets = true\n}",
)  # fmt: skip
def block_public_access(asset: Asset, ctx: CheckContext) -> Verdict:
    names = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
    states = {n: ctx.auth.public_access_block(asset, n) for n in names}
    off = [n for n, s in states.items() if s is Tri.FALSE]
    if off:
        return failed("settings are off for the bucket and the account", off=off)
    if any(s is Tri.UNKNOWN for s in states.values()):
        return unknown("account-level settings could not be read")
    return passed("all four settings are effective")


@check(
    "s3-tls-only", "Bucket policy refuses unencrypted transport", "aws.s3.bucket", "low", reads=["policy"], cis="2.1.1",
    rationale="Without this rule clients may use plain HTTP, which can be read on the way.",
    remediation="Deny s3:* when aws:SecureTransport is false.", reference=S3_GUIDE + "security-best-practices.html",
)  # fmt: skip
def tls_only(asset: Asset, ctx: CheckContext) -> Verdict:
    decision = ctx.auth.check(
        ctx.auth.anonymous, "s3:GetObject", f"{asset.id}/*", asset, {"aws:SecureTransport": "false"}
    )
    denied = [
        m
        for m in decision.matches
        if m.effect == "Deny" and m.result is Tri.TRUE and _mentions_tls(m.conditions)
    ]
    return passed("plain HTTP is denied") if denied else failed("plain HTTP requests are not denied")


def _mentions_tls(conditions: tuple[object, ...]) -> bool:
    return any(getattr(c, "key", "").lower() == "aws:securetransport" for c in conditions)


@check(
    "s3-encryption", "Default encryption is configured", "aws.s3.bucket", "low", reads=["encryption"],
    rationale="Explicit default encryption shows which key protects new objects.",
    remediation="Set default encryption; use a customer managed KMS key for sensitive data.",
    reference=S3_GUIDE + "bucket-encryption.html",
)  # fmt: skip
def bucket_encryption(asset: Asset, ctx: CheckContext) -> Verdict:
    value = asset.config["encryption"]
    return (
        passed(f"default encryption uses {value['algorithm']}")
        if value
        else failed("no default encryption configured")
    )


@check(
    "s3-versioning", "Sensitive buckets keep object versions", "aws.s3.bucket", "medium", reads=["versioning"],
    rationale="Versioning allows recovery after deletion or overwriting.", remediation="Enable versioning.",
    reference=S3_GUIDE + "Versioning.html",
    cli="aws s3api put-bucket-versioning --bucket <bucket> --versioning-configuration Status=Enabled",
)  # fmt: skip
def versioning(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if not ctx.classification(asset).sensitive:
        return None
    state = asset.config["versioning"] or "Disabled"
    return (passed if state == "Enabled" else failed)(f"versioning is {state.lower()}")


@check(
    "s3-access-logging", "Sensitive buckets log access", "aws.s3.bucket", "low", reads=["logging"],
    rationale="Without access logs it is not possible to tell which objects were read.",
    remediation="Enable server access logging or CloudTrail data events.", reference=S3_GUIDE + "ServerLogs.html",
)  # fmt: skip
def bucket_logging(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if not ctx.classification(asset).sensitive:
        return None
    return passed("access logging is on") if asset.config["logging"] else failed("access logging is off")


@check(
    "rds-public", "Databases are not publicly accessible", "aws.rds.instance", "high", reads=["publicly_accessible"], cis="2.3.3",
    rationale="A database with a public address is exposed to password guessing and engine flaws.",
    remediation="Turn off public accessibility and connect through the VPC.",
    reference=RDS_GUIDE + "USER_VPC.WorkingWithRDSInstanceinaVPC.html",
    cli="aws rds modify-db-instance --db-instance-identifier <db> --no-publicly-accessible",
)  # fmt: skip
def rds_public(asset: Asset, ctx: CheckContext) -> Verdict:
    return (
        failed("the instance has a public address")
        if asset.config["publicly_accessible"]
        else passed("private")
    )


@check(
    "rds-encryption", "Database storage is encrypted", "aws.rds.instance", "medium", reads=["encrypted"], cis="2.3.1",
    rationale="Unencrypted storage also leaves snapshots and replicas unencrypted.",
    remediation="Restore an encrypted copy of a snapshot; encryption cannot be turned on in place.",
    reference=RDS_GUIDE + "Overview.Encryption.html",
)  # fmt: skip
def rds_encryption(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("storage is encrypted") if asset.config["encrypted"] else failed("storage is not encrypted")


@check(
    "rds-auto-upgrade", "Databases install minor versions automatically", "aws.rds.instance", "low",
    reads=["auto_minor_version_upgrade"], cis="2.3.2", rationale="Minor versions carry security fixes.",
    remediation="Enable automatic minor version upgrades.", reference=RDS_GUIDE + "USER_UpgradeDBInstance.Upgrading.html",
    cli="aws rds modify-db-instance --db-instance-identifier <db> --auto-minor-version-upgrade",
)  # fmt: skip
def rds_upgrade(asset: Asset, ctx: CheckContext) -> Verdict:
    return (
        passed("enabled")
        if asset.config["auto_minor_version_upgrade"]
        else failed("minor versions are not installed")
    )


@check(
    "rds-backups", "Database backups are kept for at least 7 days", "aws.rds.instance", "medium", reads=["backup_retention_days"],
    rationale="Short retention limits recovery after destructive changes that are noticed late.",
    remediation="Set the backup retention period to 7 days or more.", reference=RDS_GUIDE + "USER_WorkingWithAutomatedBackups.html",
    cli="aws rds modify-db-instance --db-instance-identifier <db> --backup-retention-period 7",
)  # fmt: skip
def rds_backups(asset: Asset, ctx: CheckContext) -> Verdict:
    days = asset.config["backup_retention_days"]
    return (passed if days >= 7 else failed)(f"backups are kept for {days} days", days=days)


@check(
    "rds-deletion-protection", "Production databases have deletion protection", "aws.rds.instance", "low",
    reads=["deletion_protection"], rationale="Deletion protection stops accidental or malicious removal with one call.",
    remediation="Enable deletion protection.", reference=RDS_GUIDE + "USER_DeleteInstance.html",
    cli="aws rds modify-db-instance --db-instance-identifier <db> --deletion-protection",
)  # fmt: skip
def rds_deletion(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if ctx.classification(asset).environment == "development":
        return None
    return passed("enabled") if asset.config["deletion_protection"] else failed("deletion protection is off")


@check(
    "kms-rotation", "Customer managed keys rotate", "aws.kms.key", "low", reads=["rotation_enabled", "manager", "spec"], cis="3.6",
    rationale="Rotation limits how much data one key version protects.", remediation="Enable automatic key rotation.",
    reference="https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html",
    cli="aws kms enable-key-rotation --key-id <key>",
)  # fmt: skip
def kms_rotation(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.config["manager"] == "AWS" or asset.config["spec"] != "SYMMETRIC_DEFAULT":
        return None
    return passed("rotation is on") if asset.config["rotation_enabled"] else failed("rotation is off")


@check(
    "kms-public-policy", "Key policies do not admit everyone", "aws.kms.key", "critical", reads=["policy", "manager"],
    rationale="A key policy that names everyone lets any AWS account use the key.",
    remediation="Name the accounts and roles that need the key.",
    reference="https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html",
)  # fmt: skip
def kms_public(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.config["manager"] == "AWS":
        return None
    outsider = ctx.auth.external("arn:aws:iam::000000000000:role/anyone", "000000000000")
    decision = ctx.auth.check(outsider, "kms:Decrypt", asset.id, asset)
    if decision.allowed is Tri.TRUE:
        return failed("any AWS account can decrypt with this key", decision=decision.to_dict())
    if decision.allowed is Tri.UNKNOWN:
        return unknown("outside use depends on conditions", requirements=list(decision.requirements))
    return passed("limited to named principals")


@check(
    "secret-rotation", "Secrets rotate automatically", "aws.secretsmanager.secret", "low", reads=["rotation_enabled"],
    rationale="Rotation limits how long a leaked secret stays useful.", remediation="Configure rotation for the secret.",
    reference="https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets.html",
)  # fmt: skip
def secret_rotation(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("rotation is on") if asset.config["rotation_enabled"] else failed("rotation is off")


@check(
    "secret-unused", "Secrets are in use", "aws.secretsmanager.secret", "low", reads=["last_accessed_at"],
    rationale="A secret nobody reads is a credential nobody watches.", remediation="Delete the secret after confirming it is unused.",
    reference="https://docs.aws.amazon.com/secretsmanager/latest/userguide/best-practices.html",
)  # fmt: skip
def secret_unused(asset: Asset, ctx: CheckContext) -> Verdict:
    last = asset.config["last_accessed_at"]
    if last is None:
        return failed("never retrieved")
    days = ctx.age_days(last)
    return (failed if days > 90 else passed)(f"last retrieved {days} days ago", days=days)


@check(
    "ssm-plaintext-secret", "Secret-looking parameters are encrypted", "aws.ssm.parameter", "medium", reads=["parameter_type"],
    rationale="String parameters are stored and shown in clear text.", remediation="Recreate the parameter as a SecureString.",
    reference="https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-securestring.html",
)  # fmt: skip
def ssm_plaintext(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if not SECRET_NAME.search(asset.name):
        return None
    kind = asset.config["parameter_type"]
    return (
        passed("stored as SecureString")
        if kind == "SecureString"
        else failed(f"stored as {kind}", judged_by="name")
    )
