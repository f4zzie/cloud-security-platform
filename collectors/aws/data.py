"""Data stores, keys, functions and logging. Only metadata: no object, secret or value is read."""

from __future__ import annotations

import json
from typing import Any

from collectors.aws.identity import public_access_block
from collectors.aws.reader import Reader, iso, tag_map

_ACL_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
    "http://acs.amazonaws.com/groups/s3/LogDelivery": "LogDelivery",
}


class Keys:
    """Resolves key ids and aliases, as other services report them, to key ARNs."""

    def __init__(self) -> None:
        self._aliases: dict[tuple[str, str], str] = {}

    def add_alias(self, region: str, alias: str, arn: str) -> None:
        self._aliases[(region, alias)] = arn

    def resolve(self, reader: Reader, region: str, reference: str | None) -> str | None:
        if not reference:
            return None
        if ":alias/" in reference or reference.startswith("alias/"):
            alias = "alias/" + reference.split("alias/", 1)[1]
            # An alias that was not seen stays as it is; evaluation then treats the key as unknown.
            return self._aliases.get((region, alias), reader.arn("kms", region, alias))
        return reference if reference.startswith("arn:") else reader.arn("kms", region, f"key/{reference}")


def collect_keys(reader: Reader, region: str, keys: Keys) -> None:
    names: dict[str, str] = {}
    for alias in reader.listing("kms", "list_aliases", "Aliases", region, types=[]):
        if target := alias.get("TargetKeyId"):
            names[target] = alias["AliasName"].removeprefix("alias/")
            keys.add_alias(region, alias["AliasName"], reader.arn("kms", region, f"key/{target}"))
    for item in reader.listing("kms", "list_keys", "Keys", region, types=["aws.kms.key"]):
        asset = reader.add(
            "aws.kms.key", item["KeyArn"], region, name=names.get(item["KeyId"], item["KeyId"])
        )
        meta = reader.field(
            asset, "manager", "kms", "describe_key", region, value=lambda r: r["KeyMetadata"], KeyId=item["KeyId"]
        )  # fmt: skip
        if meta is None:
            for name in ("state", "spec"):
                asset.unknown[name] = asset.unknown["manager"]
        else:
            asset.config.update(manager=meta["KeyManager"], state=meta["KeyState"], spec=meta.get("KeySpec"))
        reader.field(
            asset, "policy", "kms", "get_key_policy", region, value=lambda r: json.loads(r["Policy"]), KeyId=item["KeyId"],
            PolicyName="default",
        )  # fmt: skip
        customer = meta is not None and meta["KeyManager"] == "CUSTOMER"
        if customer and meta.get("KeySpec") == "SYMMETRIC_DEFAULT" and meta["KeyState"] == "Enabled":
            reader.field(
                asset, "rotation_enabled", "kms", "get_key_rotation_status", region,
                value=lambda r: bool(r["KeyRotationEnabled"]), KeyId=item["KeyId"],
            )  # fmt: skip
        elif meta is not None:
            asset.config["rotation_enabled"] = None  # AWS rotates it, or it cannot be rotated
        if customer:
            reader.field(
                asset, "tags", "kms", "list_resource_tags", region, KeyId=item["KeyId"],
                value=lambda r: {t["TagKey"]: t["TagValue"] for t in r["Tags"]},
            )  # fmt: skip


def collect_buckets(reader: Reader, keys: Keys) -> None:
    for item in reader.listing("s3", "list_buckets", "Buckets", types=["aws.s3.bucket"]):
        name = item["Name"]
        asset = reader.add("aws.s3.bucket", f"arn:aws:s3:::{name}", name=name)
        location = reader.field(
            asset, "location", "s3", "get_bucket_location", Bucket=name,
            value=lambda r: {None: "us-east-1", "EU": "eu-west-1"}.get(r.get("LocationConstraint"), r.get("LocationConstraint")),
        )  # fmt: skip
        region = str(location or reader.session.home_region)
        asset.region = region

        def read(
            field: str, method: str, value: Any, absent: dict[str, Any] | None = None, *,
            a: Any = asset, r: str = region, n: str = name,
        ) -> None:  # fmt: skip
            reader.field(a, field, "s3", method, r, value=value, absent=absent, Bucket=n)

        def encryption(response: dict[str, Any], r: str = region) -> dict[str, Any] | None:
            rules = response["ServerSideEncryptionConfiguration"].get("Rules") or []
            default = next(
                (x["ApplyServerSideEncryptionByDefault"] for x in rules if x.get("ApplyServerSideEncryptionByDefault")), None
            )  # fmt: skip
            if default is None:
                return None
            algorithm = default["SSEAlgorithm"]
            reference = default.get("KMSMasterKeyID") or (
                "alias/aws/s3" if algorithm.startswith("aws:kms") else None
            )
            return {"algorithm": algorithm, "kms_key_arn": keys.resolve(reader, r, reference)}

        read("policy", "get_bucket_policy", lambda r: json.loads(r["Policy"]), {"NoSuchBucketPolicy": None})
        read("acl_grants", "get_bucket_acl", _acl)
        read(
            "public_access_block", "get_public_access_block", public_access_block, {"NoSuchPublicAccessBlockConfiguration": None}
        )  # fmt: skip
        read("encryption", "get_bucket_encryption", encryption, {"ServerSideEncryptionConfigurationNotFoundError": None})  # fmt: skip
        read("versioning", "get_bucket_versioning", lambda r: r.get("Status"))
        read("logging", "get_bucket_logging", lambda r: "LoggingEnabled" in r)
        # Without ownership controls, uploaded objects keep their writer's ACLs in effect.
        read(
            "object_ownership", "get_bucket_ownership_controls",
            lambda r: r["OwnershipControls"]["Rules"][0]["ObjectOwnership"], {"OwnershipControlsNotFoundError": "ObjectWriter"},
        )  # fmt: skip
        read("tags", "get_bucket_tagging", lambda r: tag_map(r["TagSet"]), {"NoSuchTagSet": {}})


def _acl(response: dict[str, Any]) -> list[dict[str, str]]:
    grants = []
    for grant in response.get("Grants") or []:
        grantee = grant["Grantee"]
        name = _ACL_GROUPS.get(grantee.get("URI", "")) or ("canonical user" if grantee.get("ID") else "other")
        grants.append({"grantee": name, "permission": grant["Permission"]})
    return grants


def collect_databases(reader: Reader, region: str) -> None:
    for item in reader.listing(
        "rds", "describe_db_instances", "DBInstances", region, types=["aws.rds.instance"]
    ):
        reader.add(
            "aws.rds.instance", item["DBInstanceArn"], region, name=item["DBInstanceIdentifier"], tags=item.get("TagList"),
            engine=item.get("Engine"), port=(item.get("Endpoint") or {}).get("Port") or item.get("DbInstancePort"),
            publicly_accessible=bool(item.get("PubliclyAccessible")),
            subnet_ids=[s["SubnetIdentifier"] for s in (item.get("DBSubnetGroup") or {}).get("Subnets") or []],
            security_groups=[g["VpcSecurityGroupId"] for g in item.get("VpcSecurityGroups") or []],
            encrypted=bool(item.get("StorageEncrypted")), backup_retention_days=item.get("BackupRetentionPeriod") or 0,
            deletion_protection=bool(item.get("DeletionProtection")), multi_az=bool(item.get("MultiAZ")),
            auto_minor_version_upgrade=bool(item.get("AutoMinorVersionUpgrade")),
            master_user_secret_arn=(item.get("MasterUserSecret") or {}).get("SecretArn"),
        )  # fmt: skip


def collect_functions(reader: Reader, region: str) -> None:
    for item in reader.listing(
        "lambda", "list_functions", "Functions", region, types=["aws.lambda.function"]
    ):
        arn, name = item["FunctionArn"], item["FunctionName"]
        environment = item.get("Environment") or {}
        asset = reader.add(
            "aws.lambda.function", arn, region, name=name, role_arn=item.get("Role"),
            runtime=item.get("Runtime"), vpc_id=(item.get("VpcConfig") or {}).get("VpcId") or None,
            # Names only. The values are dropped here and never stored or logged.
            env_names=sorted(environment.get("Variables") or {}),
        )  # fmt: skip
        if environment.get("Error"):
            reader.mark_unknown(
                [asset], "env_names", str(environment["Error"].get("ErrorCode", "unreadable"))
            )
        missing = {"ResourceNotFoundException": None}
        reader.field(asset, "policy", "lambda", "get_policy", region, FunctionName=name, absent=missing,
                     value=lambda r: json.loads(r["Policy"]))  # fmt: skip
        reader.field(asset, "function_url", "lambda", "get_function_url_config", region, FunctionName=name, absent=missing,
                     value=lambda r: {"auth_type": r["AuthType"]})  # fmt: skip
        reader.field(asset, "tags", "lambda", "list_tags", region, Resource=arn, value=lambda r: dict(r.get("Tags") or {}))  # fmt: skip


def collect_service_resources(reader: Reader, region: str) -> None:
    """Stacks and build projects act with a role; whoever may change them acts with it too.

    Parameters, outputs and environment variables are dropped here and never stored or logged."""
    for stack in reader.listing(
        "cloudformation", "describe_stacks", "Stacks", region, types=["aws.cloudformation.stack"]
    ):
        if stack["StackStatus"] != "DELETE_COMPLETE":
            reader.add("aws.cloudformation.stack", stack["StackId"], region, name=stack["StackName"],
                       tags=stack.get("Tags"), role=stack.get("RoleARN"))  # fmt: skip
    names = reader.listing("codebuild", "list_projects", "projects", region, types=["aws.codebuild.project"])
    for start in range(0, len(names), 100):  # the API takes at most 100 names
        for project in reader.listing(
            "codebuild", "batch_get_projects", "projects", region, types=["aws.codebuild.project"],
            names=names[start : start + 100],
        ):  # fmt: skip
            tags = {t["key"]: t["value"] for t in project.get("tags") or []}
            reader.add("aws.codebuild.project", project["arn"], region, name=project["name"], tags=tags,
                       role=project.get("serviceRole"))  # fmt: skip


def collect_secrets(reader: Reader, region: str, keys: Keys) -> None:
    for item in reader.listing(
        "secretsmanager", "list_secrets", "SecretList", region, types=["aws.secretsmanager.secret"]
    ):
        asset = reader.add(
            "aws.secretsmanager.secret", item["ARN"], region, name=item["Name"], tags=item.get("Tags"),
            kms_key_arn=keys.resolve(reader, region, item.get("KmsKeyId")), rotation_enabled=bool(item.get("RotationEnabled")),
            last_accessed_at=iso(item.get("LastAccessedDate")),
        )  # fmt: skip
        reader.field(asset, "policy", "secretsmanager", "get_resource_policy", region, SecretId=item["ARN"],
                     value=lambda r: json.loads(r["ResourcePolicy"]) if r.get("ResourcePolicy") else None)  # fmt: skip
    for item in reader.listing(
        "ssm", "describe_parameters", "Parameters", region, types=["aws.ssm.parameter"]
    ):
        name = item["Name"]
        asset = reader.add(
            "aws.ssm.parameter", reader.arn("ssm", region, f"parameter/{name.lstrip('/')}"), region, name=name,
            parameter_type=item["Type"], kms_key_arn=keys.resolve(reader, region, item.get("KeyId")),
        )  # fmt: skip
        reader.field(asset, "tags", "ssm", "list_tags_for_resource", region, ResourceType="Parameter", ResourceId=name,
                     value=lambda r: tag_map(r.get("TagList")))  # fmt: skip


def collect_logging(reader: Reader, region: str) -> None:
    known = {a.id for a in reader.snapshot.assets if a.type == "aws.cloudtrail.trail"}
    # Shadow trails are included, because a multi-region trail may live in a region not scanned.
    for item in reader.listing("cloudtrail", "describe_trails", "trailList", region,
                               types=["aws.cloudtrail.trail"], includeShadowTrails=True):  # fmt: skip
        arn = item["TrailARN"]
        if arn in known:
            continue
        asset = reader.add(
            "aws.cloudtrail.trail", arn, item.get("HomeRegion", region), name=item["Name"],
            multi_region=bool(item.get("IsMultiRegionTrail")), log_file_validation=bool(item.get("LogFileValidationEnabled")),
            kms_key_arn=item.get("KmsKeyId"), organization_trail=bool(item.get("IsOrganizationTrail")), bucket=item.get("S3BucketName"),
        )  # fmt: skip
        reader.field(
            asset,
            "logging",
            "cloudtrail",
            "get_trail_status",
            region,
            Name=arn,
            value=lambda r: bool(r["IsLogging"]),
        )
    detectors = "aws.guardduty.detector"
    for identifier in reader.listing("guardduty", "list_detectors", "DetectorIds", region, types=[detectors]):
        asset = reader.add(
            detectors, reader.arn("guardduty", region, f"detector/{identifier}"), region, name=str(identifier)
        )
        reader.field(asset, "enabled", "guardduty", "get_detector", region, DetectorId=identifier,
                     value=lambda r: r["Status"] == "ENABLED")  # fmt: skip
    kind = "aws.config.recorder"
    recorders = [
        reader.add(kind, reader.arn("config", region, f"config-recorder/{r['name']}"), region, name=r["name"])
        for r in reader.listing("config", "describe_configuration_recorders", "ConfigurationRecorders", region, types=[kind])
    ]  # fmt: skip
    if recorders:
        states = reader.listing(
            "config",
            "describe_configuration_recorder_status",
            "ConfigurationRecordersStatus",
            region,
            types=[],
        )
        if reason := reader.failed("DescribeConfigurationRecorderStatus", region):
            reader.mark_unknown(recorders, "recording", reason)
        else:
            active = {s["name"] for s in states if s.get("recording")}
            for recorder in recorders:
                recorder.config["recording"] = recorder.name in active
