"""IAM, account settings and Organizations."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from analyzers.model import Account, Asset, NamedPolicy, OrgState, PolicyLevel
from collectors.aws.reader import FAILURES, Reader, describe, iso, tag_map

IAM_TYPES = ("aws.iam.user", "aws.iam.group", "aws.iam.role", "aws.iam.policy")


def collect_iam(reader: Reader, last_accessed: bool = False) -> None:
    client = reader.session.client("iam")
    details: dict[str, list[dict[str, Any]]] = {
        k: [] for k in ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")
    }
    try:
        for page in client.get_paginator("get_account_authorization_details").paginate():
            for key, items in details.items():
                items.extend(page.get(key) or [])
    except FAILURES as error:
        reader.gap("iam", "GetAccountAuthorizationDetails", "global", error, asset_types=list(IAM_TYPES))
    groups = {g["GroupName"]: g["Arn"] for g in details["GroupDetailList"]}
    for item in details["GroupDetailList"]:
        reader.add("aws.iam.group", item["Arn"], name=item["GroupName"], **_policies(item, "Group"))
    for item in details["UserDetailList"]:
        _user(reader, item, groups)
    roles = [_role(reader, item) for item in details["RoleDetailList"]]
    _managed_policies(reader, details)
    if last_accessed:
        _last_accessed(reader, [r for r in roles if not r.config["service_linked"]])
    for provider in reader.listing(
        "iam", "list_open_id_connect_providers", "OpenIDConnectProviderList", types=["aws.iam.oidc_provider"]
    ):
        arn = provider["Arn"]
        asset = reader.add("aws.iam.oidc_provider", arn, name=arn.split("/", 1)[-1])
        asset.config["url"] = asset.name
        reader.field(
            asset, "client_ids", "iam", "get_open_id_connect_provider",
            value=lambda r: list(r.get("ClientIDList", [])), OpenIDConnectProviderArn=arn,
        )  # fmt: skip


def _policies(item: dict[str, Any], kind: str) -> dict[str, Any]:
    return {
        "inline_policies": [
            {"name": p["PolicyName"], "document": p["PolicyDocument"]} for p in item.get(f"{kind}PolicyList") or []
        ],
        "attached_policies": [p["PolicyArn"] for p in item.get("AttachedManagedPolicies") or []],
        **({"boundary": (item.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")} if kind != "Group" else {}),
    }  # fmt: skip


def mask_key(key_id: str) -> str:
    return f"{key_id[:4]}...{key_id[-4:]}"


def _user(reader: Reader, item: dict[str, Any], groups: dict[str, str]) -> None:
    name = item["UserName"]
    asset = reader.add(
        "aws.iam.user", item["Arn"], name=name, tags=item.get("Tags"), path=item.get("Path", "/"), last_accessed=None,
        # A group missing from the listing keeps its ARN, so that evaluation treats it as unknown.
        groups=[groups.get(g, reader.arn("iam", "", f"group/{g}")) for g in item.get("GroupList") or []],
        **_policies(item, "User"),
    )  # fmt: skip
    reader.field(
        asset, "password_enabled", "iam", "get_login_profile", value=lambda r: True,
        absent={"NoSuchEntity": False}, UserName=name,
    )  # fmt: skip
    reader.field(
        asset, "mfa_devices", "iam", "list_mfa_devices", value=lambda r: len(r["MFADevices"]), UserName=name
    )

    def keys(response: dict[str, Any]) -> list[dict[str, Any]]:
        found = []
        for key in response["AccessKeyMetadata"]:
            used = reader.session.client("iam").get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
            found.append(
                {
                    "id": mask_key(key["AccessKeyId"]),
                    "status": key["Status"],
                    "created_at": iso(key["CreateDate"]),
                    "last_used_at": iso(used["AccessKeyLastUsed"].get("LastUsedDate")),
                }
            )
        return found

    reader.field(asset, "access_keys", "iam", "list_access_keys", value=keys, UserName=name)


def _role(reader: Reader, item: dict[str, Any]) -> Asset:
    path = item.get("Path", "/")
    return reader.add(
        "aws.iam.role", item["Arn"], name=item["RoleName"], tags=item.get("Tags"), path=path,
        trust_policy=item["AssumeRolePolicyDocument"], service_linked=path.startswith("/aws-service-role/"),
        instance_profiles=[p["Arn"] for p in item.get("InstanceProfileList") or []],
        last_used_at=iso((item.get("RoleLastUsed") or {}).get("LastUsedDate")), last_accessed=None,
        **_policies(item, "Role"),
    )  # fmt: skip


def _managed_policies(reader: Reader, details: dict[str, list[dict[str, Any]]]) -> None:
    entities = [*details["UserDetailList"], *details["RoleDetailList"], *details["GroupDetailList"]]
    used = {p["PolicyArn"] for e in entities for p in e.get("AttachedManagedPolicies") or []}
    used |= {(e.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn") for e in entities}
    for item in details["Policies"]:
        arn = item["Arn"]
        aws_managed = arn.startswith("arn:aws:iam::aws:")
        if aws_managed and arn not in used:
            continue
        versions = item.get("PolicyVersionList") or []
        default = next((v for v in versions if v.get("IsDefaultVersion")), None)
        asset = reader.add(
            "aws.iam.policy", arn, name=item.get("PolicyName") or arn.rsplit("/", 1)[-1], aws_managed=aws_managed,
            document=(default or {}).get("Document"),
            versions=[{"id": v["VersionId"], "is_default": bool(v.get("IsDefaultVersion"))} for v in versions],
        )  # fmt: skip
        if asset.config["document"] is None:
            reader.mark_unknown([asset], "document", "the default version was not returned")


def _last_accessed(
    reader: Reader, roles: list[Asset], attempts: int = 30, sleep: Callable[[float], None] = time.sleep
) -> None:
    """IAM prepares these reports asynchronously: request all, then fetch them."""
    client = reader.session.client("iam")
    jobs: list[tuple[Asset, str]] = []
    operation = "GenerateServiceLastAccessedDetails"
    for role in roles:
        try:
            jobs.append((role, client.generate_service_last_accessed_details(Arn=role.id)["JobId"]))
        except FAILURES as error:
            reader._unknown(role, "last_accessed", "iam", operation, error)
            role.config.pop("last_accessed", None)
    operation = "GetServiceLastAccessedDetails"
    for role, job in jobs:
        role.config.pop("last_accessed", None)
        try:
            for _ in range(attempts):
                answer = client.get_service_last_accessed_details(JobId=job)
                if answer["JobStatus"] != "IN_PROGRESS":
                    break
                sleep(1)
            if answer["JobStatus"] != "COMPLETED":
                role.unknown["last_accessed"] = f"the report ended as {answer['JobStatus']}"
                continue
            entries = list(answer["ServicesLastAccessed"])
            while answer.get("IsTruncated"):
                answer = client.get_service_last_accessed_details(JobId=job, Marker=answer["Marker"])
                entries.extend(answer["ServicesLastAccessed"])
        except FAILURES as error:
            reader._unknown(role, "last_accessed", "iam", operation, error)
            continue
        role.config["last_accessed"] = [
            {"service": e["ServiceNamespace"], "last_authenticated": iso(e.get("LastAuthenticated"))} for e in entries
        ]  # fmt: skip


BLOCK_FIELDS = {
    "block_public_acls": "BlockPublicAcls",
    "ignore_public_acls": "IgnorePublicAcls",
    "block_public_policy": "BlockPublicPolicy",
    "restrict_public_buckets": "RestrictPublicBuckets",
}


def public_access_block(response: dict[str, Any]) -> dict[str, bool]:
    block = response["PublicAccessBlockConfiguration"]
    return {ours: bool(block.get(theirs, False)) for ours, theirs in BLOCK_FIELDS.items()}


def collect_account(reader: Reader) -> None:
    target = reader.session.target
    asset = reader.add(
        "aws.account", reader.arn("iam", "", "root"), name=target.name, tags=dict(target.tags or {})
    )
    summary = {"root_mfa": "AccountMFAEnabled", "root_access_keys": "AccountAccessKeysPresent"}
    first = reader.field(
        asset, "root_mfa", "iam", "get_account_summary", value=lambda r: r["SummaryMap"], absent=None
    )
    if first is None:
        asset.unknown["root_access_keys"] = asset.unknown["root_mfa"]
    else:
        for name, key in summary.items():
            asset.config.pop(name, None)
            if key not in first:
                asset.unknown[name] = "missing from the account summary"
            else:
                asset.config[name] = bool(first[key]) if name == "root_mfa" else int(first[key])

    def password_policy(response: dict[str, Any]) -> dict[str, Any]:
        policy = response["PasswordPolicy"]
        return {
            "minimum_length": policy.get("MinimumPasswordLength"),
            "reuse_prevention": policy.get("PasswordReusePrevention"),
            "require_symbols": policy.get("RequireSymbols", False),
            "require_numbers": policy.get("RequireNumbers", False),
            "require_uppercase": policy.get("RequireUppercaseCharacters", False),
            "require_lowercase": policy.get("RequireLowercaseCharacters", False),
            "max_age_days": policy.get("MaxPasswordAge"),
        }

    reader.field(
        asset, "password_policy", "iam", "get_account_password_policy", value=password_policy,
        absent={"NoSuchEntity": None},
    )  # fmt: skip
    reader.field(
        asset, "s3_public_access_block", "s3control", "get_public_access_block", value=public_access_block,
        absent={"NoSuchPublicAccessBlockConfiguration": None}, AccountId=reader.account_id,
    )  # fmt: skip


# -- Organizations ------------------------------------------------------------------


def organization_state(reader: Reader) -> Account:
    """The account's place in an organisation, without its policies."""
    account = Account(id=reader.account_id, name=reader.session.target.name)
    try:
        org = reader.session.client("organizations").describe_organization()["Organization"]
    except FAILURES as error:
        if describe(error)[0] == "AWSOrganizationsNotInUseException":
            account.org_state, account.scp_levels, account.rcp_levels = "none", [], []
        else:
            reader.gap("organizations", "DescribeOrganization", "global", error)
        return account
    state: OrgState = "management" if org["MasterAccountId"] == reader.account_id else "member"
    account.org_state, account.org_id = state, org["Id"]
    if org.get("FeatureSet") == "CONSOLIDATED_BILLING":  # such organisations have no control policies
        account.scp_levels, account.rcp_levels = [], []
    return account


class OrganizationPolicies:
    """Reads control policies with the management (or a delegated) account's session."""

    KINDS = {"scp_levels": "SERVICE_CONTROL_POLICY", "rcp_levels": "RESOURCE_CONTROL_POLICY"}

    def __init__(self, reader: Reader) -> None:
        self.reader = reader
        self.client = reader.session.client("organizations")
        self._documents: dict[str, NamedPolicy] = {}
        self._enabled: set[str] | None = None

    def fill(self, account: Account) -> bool:
        """Set the levels that are still unknown; returns False after recording a gap."""
        operation = "ListRoots"
        try:
            if self._enabled is None:
                roots = self.client.list_roots()["Roots"]
                self._enabled = {
                    t["Type"] for r in roots for t in r.get("PolicyTypes", []) if t["Status"] == "ENABLED"
                }
            operation = "ListParents"
            chain = [account.id]
            while not chain[-1].startswith("r-"):
                chain.append(self.client.list_parents(ChildId=chain[-1])["Parents"][0]["Id"])
            operation = "ListPoliciesForTarget"
            found: dict[str, list[PolicyLevel]] = {}
            for name, kind in self.KINDS.items():
                enabled = kind in self._enabled
                found[name] = [self._level(target, kind) for target in reversed(chain)] if enabled else []
        except FAILURES as error:
            self.reader.gap("organizations", operation, "global", error)
            return False
        account.scp_levels, account.rcp_levels = found["scp_levels"], found["rcp_levels"]
        return True

    def _level(self, target: str, kind: str) -> PolicyLevel:
        policies = []
        for page in self.client.get_paginator("list_policies_for_target").paginate(
            TargetId=target, Filter=kind
        ):
            for item in page["Policies"]:
                if item["Id"] not in self._documents:
                    policy = self.client.describe_policy(PolicyId=item["Id"])["Policy"]
                    self._documents[item["Id"]] = NamedPolicy(
                        name=item["Name"], document=json.loads(policy["Content"]), arn=item.get("Arn")
                    )
                policies.append(self._documents[item["Id"]])
        return PolicyLevel(target=target, policies=policies)


__all__ = ["OrganizationPolicies", "collect_account", "collect_iam", "organization_state", "tag_map"]
