"""Every check is exercised for pass, fail and unknown."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from analyzers.checks import CHECKS, CheckContext, Status, run_checks
from analyzers.model import Asset, CoverageGap, Snapshot, SnapshotIndex
from collectors.authoring import ALLOW_ALL, OPEN_ACL, SnapshotBuilder, acl, allow, deny, policy, rule, trust

NOW = datetime(2026, 12, 1, tzinfo=UTC)
A = "111111111111"
OFF = dict.fromkeys(
    ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"), False
)
GITHUB = "token.actions.githubusercontent.com"
Build = Callable[[SnapshotBuilder], str]


def key(
    created: str, used: str | None = "2026-11-30T00:00:00+00:00", status: str = "Active"
) -> dict[str, Any]:
    return {"id": created, "status": status, "created_at": created, "last_used_at": used}


FRESH, STALE = key("2026-11-01T00:00:00+00:00"), key("2025-01-01T00:00:00+00:00")


def account(**config: Any) -> Build:
    def build(b: SnapshotBuilder) -> str:
        asset = b.find(b.arn("iam", "root"))
        asset.config.update(config)
        return asset.id

    return build


def of(method: str, *args: Any, **kwargs: Any) -> Build:
    return lambda b: getattr(b, method)(*args, **kwargs)


def sg(name: str, ingress: list[dict[str, Any]], egress: list[dict[str, Any]] | None = None) -> Build:
    def build(b: SnapshotBuilder) -> str:
        b.security_group(name, "vpc-a", ingress, egress)
        return b.arn("ec2", f"security-group/sg-{name}")

    return build


def raw(asset_type: str, resource: str, **config: Any) -> Build:
    return lambda b: b.asset(asset_type, b.arn(asset_type.split(".")[1], resource), name="x", **config)


def public_instance(ingress: list[dict[str, Any]], acls: Any = None) -> Build:
    def build(b: SnapshotBuilder) -> str:
        net = b.network(acls=acls)
        group = b.security_group("web", net["vpc"], ingress)
        return b.instance("i", net["public"], [group], public_ip="198.51.100.1")

    return build


def balancer(ports: list[int], **config: Any) -> Build:
    return lambda b: b.load_balancer("lb", ["subnet-a"], [], ports, [], **config)


def tls_listener(ssl_policy: str) -> Build:
    def build(b: SnapshotBuilder) -> str:
        arn = b.load_balancer("lb", ["subnet-a"], [], [443], [])
        b.find(arn).config["listeners"][0]["ssl_policy"] = ssl_policy
        return arn

    return build


def function(**config: Any) -> Build:
    return lambda b: b.function("f", b.role("f"), **config)


def present(asset_type: str, **config: Any) -> Build:
    def build(b: SnapshotBuilder) -> str:
        raw(asset_type, "x", **config)(b)
        return b.arn("iam", "root")

    return build


def oidc(**condition: Any) -> Build:
    provider = f"arn:aws:iam::{A}:oidc-provider/{GITHUB}"
    extra = {"Condition": condition} if condition else {}
    return of("role", "r", trust({"Federated": provider}, "sts:AssumeRoleWithWebIdentity", **extra))


PUBLIC_READ = policy(allow("s3:GetObject", "arn:aws:s3:::b/*", Principal="*"))
FN = f"arn:aws:lambda:us-east-1:{A}:function:f"
PUBLIC_URL = policy(allow("lambda:InvokeFunctionUrl", FN, Principal="*"))
PUBLIC_INVOKE = policy(allow("lambda:InvokeFunction", FN, Principal="*"))
TLS_DENY = policy(
    deny(
        "s3:*",
        ["arn:aws:s3:::b", "arn:aws:s3:::b/*"],
        Principal="*",
        Condition={"Bool": {"aws:SecureTransport": "false"}},
    )
)
SENSITIVE = {"DataClassification": "restricted"}
USED = [{"service": "s3", "last_authenticated": "2026-11-20T00:00:00+00:00"}]
UNUSED = [*USED, {"service": "ec2", "last_authenticated": None}]
TRAIL = {"logging": True, "multi_region": True, "log_file_validation": True, "kms_key_arn": None}

# check id -> (failing asset, passing asset)
CASES: dict[str, tuple[Build, Build]] = {
    "iam-root-mfa": (account(root_mfa=False), account(root_mfa=True)),
    "iam-root-access-key": (account(root_access_keys=1), account()),
    "iam-password-length": (account(password_policy=None), account()),
    "iam-password-reuse": (account(password_policy={"minimum_length": 14}), account()),
    "iam-user-mfa": (of("user", "u", password_enabled=True), of("user", "u", password_enabled=True, mfa_devices=1)),
    "iam-access-key-age": (of("user", "u", access_keys=[STALE]), of("user", "u", access_keys=[FRESH])),
    "iam-single-active-key": (of("user", "u", access_keys=[FRESH, STALE]), of("user", "u", access_keys=[FRESH, key("2025-01-01T00:00:00+00:00", status="Inactive")])),
    "iam-unused-key": (of("user", "u", access_keys=[key("2026-01-01T00:00:00+00:00", None)]), of("user", "u", access_keys=[FRESH])),
    "iam-user-direct-policy": (of("user", "u", inline={"p": policy(allow("s3:*"))}), of("user", "u")),
    "iam-full-admin-policy": (of("managed_policy", "p", ALLOW_ALL), of("managed_policy", "p", policy(allow("s3:*")))),
    "iam-role-trust-anyone": (of("role", "r", trust("*")), of("role", "r", trust({"AWS": "222222222222"}))),
    "iam-external-trust-external-id": (of("role", "r", trust({"AWS": "222222222222"})), of("role", "r", trust({"AWS": "222222222222"}, Condition={"StringEquals": {"sts:ExternalId": "x"}}))),
    "iam-oidc-subject": (oidc(), oidc(StringEquals={f"{GITHUB}:sub": "repo:org/app:ref:refs/heads/main"})),
    "iam-unused-permissions": (of("role", "r", last_accessed=UNUSED), of("role", "r", last_accessed=USED)),
    "s3-public-access": (of("bucket", "b", policy=PUBLIC_READ, public_access_block=OFF), of("bucket", "b", policy=PUBLIC_READ)),
    "s3-block-public-access": (of("bucket", "b", public_access_block=None), of("bucket", "b")),
    "s3-tls-only": (of("bucket", "b"), of("bucket", "b", policy=TLS_DENY)),
    "s3-encryption": (of("bucket", "b", encryption=None), of("bucket", "b")),
    "s3-versioning": (of("bucket", "b", tags=SENSITIVE, versioning=None), of("bucket", "b", tags=SENSITIVE)),
    "s3-access-logging": (of("bucket", "b", tags=SENSITIVE, logging=False), of("bucket", "b", tags=SENSITIVE)),
    "rds-public": (of("database", "d", [], [], publicly_accessible=True), of("database", "d", [], [])),
    "rds-encryption": (of("database", "d", [], [], encrypted=False), of("database", "d", [], [])),
    "rds-auto-upgrade": (of("database", "d", [], [], auto_minor_version_upgrade=False), of("database", "d", [], [])),
    "rds-backups": (of("database", "d", [], [], backup_retention_days=1), of("database", "d", [], [])),
    "rds-deletion-protection": (of("database", "d", [], [], deletion_protection=False), of("database", "d", [], [])),
    "kms-rotation": (of("key", "k", rotation_enabled=False), of("key", "k")),
    "kms-public-policy": (of("key", "k", policy(allow("kms:*", Principal="*"))), of("key", "k")),
    "secret-rotation": (of("secret", "s", rotation_enabled=False), of("secret", "s")),
    "secret-unused": (of("secret", "s", last_accessed_at=None), of("secret", "s")),
    "ssm-plaintext-secret": (of("parameter", "db_password", "String"), of("parameter", "db_password")),
    "ec2-imdsv2": (of("instance", "i", "s", [], imds={"http_tokens": "optional"}), of("instance", "i", "s", [])),
    "ec2-admin-port-reachable": (public_instance([rule(22, "0.0.0.0/0")]), public_instance([rule(22, "0.0.0.0/0")], [acl(10, "deny", ports=(22, 22)), *OPEN_ACL])),
    "ec2-sg-admin-ports": (sg("a", [rule((20, 30), "0.0.0.0/0")]), sg("a", [rule(22, "10.0.0.0/8")])),
    "ec2-sg-data-ports": (sg("a", [rule(5432, "::/0")]), sg("a", [rule(443, "0.0.0.0/0")])),
    "ec2-sg-all-traffic": (sg("a", [rule(None, "0.0.0.0/0")]), sg("a", [rule(None, "sg-b")])),
    "ec2-default-sg": (sg("default", [rule(None, "sg-default")]), sg("default", [], [])),
    "vpc-nacl-admin-ports": (raw("aws.ec2.network_acl", "a", entries=OPEN_ACL), raw("aws.ec2.network_acl", "a", entries=[acl(1, "deny", ports=(22, 22)), acl(2, "deny", ports=(3389, 3389)), *OPEN_ACL])),
    "ec2-volume-encryption": (raw("aws.ec2.volume", "v", encrypted=False), raw("aws.ec2.volume", "v", encrypted=True)),
    "ec2-ebs-default-encryption": (raw("aws.ec2.region_settings", "r", ebs_encryption_by_default=False), raw("aws.ec2.region_settings", "r", ebs_encryption_by_default=True)),
    "ec2-public-snapshot": (raw("aws.ec2.snapshot", "s", public=True), raw("aws.ec2.snapshot", "s", public=False)),
    "vpc-flow-logs": (raw("aws.ec2.vpc", "v", flow_logs=False), raw("aws.ec2.vpc", "v", flow_logs=True)),
    "elb-https": (balancer([80, 443]), balancer([443])),
    "elb-tls-policy": (tls_listener("ELBSecurityPolicy-2016-08"), tls_listener("ELBSecurityPolicy-TLS13-1-2-2021-06")),
    "elb-access-logs": (balancer([443], access_logs=False), balancer([443])),
    "lambda-public-url": (function(function_url={"auth_type": "NONE"}, policy=PUBLIC_URL), function(function_url={"auth_type": "AWS_IAM"})),
    "lambda-public-policy": (function(policy=PUBLIC_INVOKE), function()),
    "lambda-runtime": (function(runtime="python3.8"), function(runtime="python3.13")),
    "lambda-secret-env": (function(env_names=["DB_PASSWORD"]), function(env_names=["REGION"])),
    "cloudtrail-multi-region": (account(), present("aws.cloudtrail.trail", **TRAIL)),
    "cloudtrail-validation": (raw("aws.cloudtrail.trail", "t", **{**TRAIL, "log_file_validation": False}), raw("aws.cloudtrail.trail", "t", **TRAIL)),
    "cloudtrail-kms": (raw("aws.cloudtrail.trail", "t", **TRAIL), raw("aws.cloudtrail.trail", "t", **{**TRAIL, "kms_key_arn": "k"})),
    "guardduty-enabled": (account(), present("aws.guardduty.detector", enabled=True)),
    "config-enabled": (account(), present("aws.config.recorder", recording=True)),
}  # fmt: skip

CLOUD: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    "azure-storage-public-blob": ({"allow_blob_public_access": True}, {"allow_blob_public_access": False}),
    "azure-storage-https": ({"https_only": False}, {"https_only": True}),
    "azure-nsg-admin-ports": (
        {"rules": [{"name": "a", "priority": 100, "direction": "Inbound", "access": "Allow", "protocol": "Tcp", "sources": ["*"], "ports": ["20-30"]}]},
        {"rules": [{"name": "d", "priority": 90, "direction": "Inbound", "access": "Deny", "protocol": "*", "sources": ["*"], "ports": ["*"]},
                   {"name": "a", "priority": 100, "direction": "Inbound", "access": "Allow", "protocol": "Tcp", "sources": ["*"], "ports": ["22"]}]},
    ),
    "azure-owner-assignment": ({"owners": list("abcd")}, {"owners": ["a"]}),
    "gcp-bucket-public": (
        {"bindings": [{"role": "r", "members": ["allUsers"]}], "public_access_prevention": "inherited"},
        {"bindings": [{"role": "r", "members": ["allUsers"]}], "public_access_prevention": "enforced"},
    ),
    "gcp-firewall-admin-ports": (
        {"allowed": [{"protocol": "tcp", "ports": ["22"]}], "source_ranges": ["0.0.0.0/0"], "disabled": False, "direction": "INGRESS"},
        {"allowed": [{"protocol": "tcp", "ports": ["443"]}], "source_ranges": ["0.0.0.0/0"], "disabled": False, "direction": "INGRESS"},
    ),
    "gcp-primitive-roles": (
        {"bindings": [{"role": "roles/editor", "members": ["serviceAccount:x"]}]},
        {"bindings": [{"role": "roles/editor", "members": ["user:x"]}]},
    ),
}  # fmt: skip
GRAPH_BASED = {"iam-privilege-escalation", "iam-role-privilege-escalation"}


def evaluate(
    check_id: str, build: Build, mutate: Callable[[SnapshotBuilder, str], None] | None = None
) -> list[Any]:
    b = SnapshotBuilder(NOW)
    b.account(A)
    asset_id = build(b)
    if mutate:
        mutate(b, asset_id)
    context = CheckContext(SnapshotIndex(b.snapshot))
    return [r for r in run_checks(context) if r.check_id == check_id and r.asset_id == asset_id]


def test_catalogue_is_complete_and_tested() -> None:
    aws = [c for c in CHECKS.values() if c.provider == "aws"]
    assert len(aws) >= 35
    assert set(CHECKS) == set(CASES) | set(CLOUD) | GRAPH_BASED
    for item in CHECKS.values():
        assert item.rationale and item.remediation and item.reference.startswith("https://")


@pytest.mark.parametrize("check_id", CASES)
def test_pass_and_fail(check_id: str) -> None:
    bad, good = CASES[check_id]
    assert [r.status for r in evaluate(check_id, bad)] == [Status.FAIL]
    assert [r.status for r in evaluate(check_id, good)] == [Status.PASS]


@pytest.mark.parametrize("check_id", [i for i in CASES if CHECKS[i].reads])
def test_unreadable_field_is_unknown(check_id: str) -> None:
    """Even for an asset that would pass, a failed read never yields a pass."""
    for field in CHECKS[check_id].reads:

        def hide(b: SnapshotBuilder, asset_id: str, field: str = field) -> None:
            asset = b.find(asset_id)
            asset.config.pop(field)
            asset.unknown[field] = "AccessDenied"

        for build in CASES[check_id]:
            assert [r.status for r in evaluate(check_id, build, hide)] == [Status.UNKNOWN], field


@pytest.mark.parametrize("check_id", [i for i in CASES if CHECKS[i].reads])
def test_field_missing_from_snapshot_is_unknown(check_id: str) -> None:
    def forget(b: SnapshotBuilder, asset_id: str) -> None:
        b.find(asset_id).config.pop(CHECKS[check_id].reads[0])

    assert [r.status for r in evaluate(check_id, CASES[check_id][1], forget)] == [Status.UNKNOWN]


@pytest.mark.parametrize("check_id", [i for i, c in CHECKS.items() if c.provider == "aws"])
def test_failed_listing_is_unknown(check_id: str) -> None:
    b = SnapshotBuilder(NOW)
    b.account(A)
    b.snapshot.assets.clear()
    b.gap("svc", "List", CHECKS[check_id].asset_type)
    results = [r for r in run_checks(CheckContext(SnapshotIndex(b.snapshot))) if r.check_id == check_id]
    assert [r.status for r in results] == [Status.UNKNOWN]


@pytest.mark.parametrize("check_id", [i for i, c in CHECKS.items() if c.needs_types])
def test_absence_is_not_claimed_when_the_listing_failed(check_id: str) -> None:
    def deny_listing(b: SnapshotBuilder, _: str) -> None:
        b.gap("svc", "List", *CHECKS[check_id].needs_types)

    bad, good = CASES[check_id]
    assert [r.status for r in evaluate(check_id, bad, deny_listing)] == [Status.UNKNOWN]
    # What was listed still counts.
    assert [r.status for r in evaluate(check_id, good, deny_listing)] == [Status.PASS]


@pytest.mark.parametrize("check_id", CLOUD)
def test_azure_and_gcp(check_id: str) -> None:
    item = CHECKS[check_id]
    states = []
    for config in (*CLOUD[check_id], {}):
        asset = Asset(id="x", type=item.asset_type, account_id="sub", config=config)
        snapshot = Snapshot(collected_at=NOW, provider=item.provider, assets=[asset])  # type: ignore[arg-type]
        states += [
            r.status for r in run_checks(CheckContext(SnapshotIndex(snapshot))) if r.check_id == check_id
        ]
    assert states == [Status.FAIL, Status.PASS, Status.UNKNOWN]


def test_public_bucket_nuances() -> None:
    def status(**config: Any) -> Status:
        return evaluate("s3-public-access", of("bucket", "b", **config))[0].status

    narrow = policy(
        allow(
            "s3:GetObject",
            "arn:aws:s3:::b/*",
            Principal="*",
            Condition={"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
        )
    )
    org = policy(
        allow(
            "s3:GetObject",
            "arn:aws:s3:::b/*",
            Principal="*",
            Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}},
        )
    )
    grants = [{"grantee": "AllUsers", "permission": "READ"}]
    assert status(policy=narrow, public_access_block=OFF) is Status.UNKNOWN
    assert status(policy=org, public_access_block=OFF) is Status.PASS
    assert (
        status(policy=PUBLIC_READ, public_access_block=OFF, tags={"classification": "public"}) is Status.PASS
    )
    assert status(acl_grants=grants, object_ownership="ObjectWriter", public_access_block=OFF) is Status.FAIL
    assert (
        status(acl_grants=grants, object_ownership="BucketOwnerEnforced", public_access_block=OFF)
        is Status.PASS
    )
    assert status(acl_grants=grants, object_ownership="ObjectWriter") is Status.PASS


def test_unknown_account_block_does_not_hide_a_public_policy() -> None:
    def hide(b: SnapshotBuilder, _: str) -> None:
        root = b.find(b.arn("iam", "root"))
        root.config.pop("s3_public_access_block")
        root.unknown["s3_public_access_block"] = "AccessDenied"

    build = of("bucket", "b", policy=PUBLIC_READ, public_access_block=OFF)
    assert evaluate("s3-public-access", build, hide)[0].status is Status.UNKNOWN


@pytest.mark.parametrize(
    ("subject", "status"),
    [
        ("repo:org/app:*", Status.PASS),
        ("repo:org/*", Status.FAIL),
        ("repo:*", Status.FAIL),
        ("*", Status.FAIL),
    ],
)
def test_oidc_subject_patterns(subject: str, status: Status) -> None:
    assert evaluate("iam-oidc-subject", oidc(StringLike={f"{GITHUB}:sub": subject}))[0].status is status


def test_new_runtime_is_unknown() -> None:
    assert evaluate("lambda-runtime", function(runtime="python9.9"))[0].status is Status.UNKNOWN


def test_gap_in_another_account_does_not_matter() -> None:
    def other(b: SnapshotBuilder, _: str) -> None:
        b.snapshot.gaps.append(CoverageGap(account_id="999999999999", service="g", operation="l", code="x", asset_types=["aws.guardduty.detector"]))  # fmt: skip

    assert evaluate("guardduty-enabled", account(), other)[0].status is Status.FAIL


def test_every_result_shows_what_was_read() -> None:
    def failing(b: SnapshotBuilder, _: str) -> None:
        b.user("tom", password_enabled=True)
        b.snapshot.gaps.append(CoverageGap(account_id=b.account_id, service="rds", operation="DescribeDBInstances", code="AccessDenied", asset_types=["aws.rds.instance"]))  # fmt: skip

    b = SnapshotBuilder(NOW)
    b.account(A)
    failing(b, "")
    results = run_checks(CheckContext(SnapshotIndex(b.snapshot)))
    mfa = next(r for r in results if r.check_id == "iam-user-mfa")
    assert mfa.evidence == {"password_enabled": True, "mfa_devices": 0}
    database = next(r for r in results if r.check_id == "rds-public")
    assert database.evidence == {"operation": "rds:DescribeDBInstances", "error": "AccessDenied"}
