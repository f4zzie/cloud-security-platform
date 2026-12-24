"""The live collector against moto. moto is not AWS: see docs/LIMITATIONS.md."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError

from analyzers.checks import CheckContext, Status, run_checks
from analyzers.model import Asset, Snapshot, SnapshotIndex
from attack_paths.analysis import analyze
from attack_paths.graph import Assurance
from collectors.aws.collector import AwsCollector
from collectors.aws.reader import Reader
from collectors.aws.session import AwsSession, AwsTarget
from collectors.base import CollectorError
from tests.integration.collectors.lab import REGION, SECRET_VALUE, TARGET, A, collect, populate, refuse


def one(snapshot: Snapshot, asset_type: str, name: str | None = None) -> Asset:
    found = [a for a in snapshot.assets if a.type == asset_type and (name is None or a.name == name)]
    assert len(found) == 1, [a.name for a in found]
    return found[0]


def test_normalisation(aws: None) -> None:
    ids = populate()
    snapshot = collect(last_accessed=True)
    assert snapshot.source == "live" and not snapshot.synthetic
    assert snapshot.gaps == []
    assert [a for a in snapshot.assets if a.unknown] == []

    ana, ben = one(snapshot, "aws.iam.user", "ana"), one(snapshot, "aws.iam.user", "ben")
    assert ana.tags == {"team": "ops"} and ana.config["groups"] == [f"arn:aws:iam::{A}:group/ops"]
    assert ana.config["password_enabled"] is True and ana.config["mfa_devices"] == 0
    assert ben.config["password_enabled"] is False and ben.config["boundary"] is None
    assert one(snapshot, "aws.iam.role", "bounded").config["boundary"] == ids["limit"]
    assert ana.config["access_keys"][0]["status"] == "Active"
    assert ids["access_key"] not in snapshot.model_dump_json()  # stored masked

    limit = one(snapshot, "aws.iam.policy", "limit")
    assert limit.config["document"]["Statement"][0]["Action"] == "s3:Get*"
    assert [v["is_default"] for v in limit.config["versions"]].count(True) == 1 and len(
        limit.config["versions"]
    ) == 2
    aws_managed = [a.name for a in snapshot.assets if a.type == "aws.iam.policy" and a.config["aws_managed"]]
    assert aws_managed == ["ReadOnlyAccess"]  # only policies that are in use

    role = one(snapshot, "aws.iam.role", "web")
    assert role.config["instance_profiles"] == [f"arn:aws:iam::{A}:instance-profile/web"]
    assert role.config["last_accessed"] == [
        {"service": "s3", "last_authenticated": "2020-01-02T03:04:05+00:00"}
    ]
    assert one(snapshot, "aws.iam.oidc_provider").config["client_ids"] == ["sts.amazonaws.com"]

    instance = one(snapshot, "aws.ec2.instance", "web-1")
    nic = instance.config["network_interfaces"][0]
    assert nic["public_ip"] and nic["subnet_id"] == ids["subnet"] and nic["security_groups"] == [ids["group"]]
    assert instance.config["imds"]["http_tokens"] == "required" and instance.config["ssm_managed"] is True
    group = one(snapshot, "aws.ec2.security_group", "web").config
    assert (group["ingress"][0]["from_port"], group["ingress"][0]["cidrs"]) == (22, ["0.0.0.0/0"])
    assert group["ingress"][1]["sg_refs"] == [ids["group"]]
    routes = [r for a in snapshot.assets if a.type == "aws.ec2.route_table" for r in a.config["routes"]]
    assert {"destination": "0.0.0.0/0", "target": ids["igw"], "state": "active"} in routes
    vpcs = {
        a.id.rsplit("/", 1)[-1]: a.config["flow_logs"] for a in snapshot.assets if a.type == "aws.ec2.vpc"
    }
    assert vpcs[ids["vpc"]] is True and list(vpcs.values()).count(True) == 1
    public = {
        a.id.rsplit("/", 1)[-1]
        for a in snapshot.assets
        if a.type == "aws.ec2.snapshot" and a.config["public"]
    }
    assert ids["shared"] in public

    bucket, closed = one(snapshot, "aws.s3.bucket", "lab-data"), one(snapshot, "aws.s3.bucket", "lab-closed")
    assert bucket.tags == {"DataClassification": "restricted"}
    assert bucket.config["encryption"] == {
        "algorithm": "aws:kms",
        "kms_key_arn": ids["key"],
    }  # alias resolved
    assert bucket.config["public_access_block"] is None and bucket.config["versioning"] is None
    assert closed.region == "eu-west-1" and closed.config["policy"] is None
    assert all(closed.config["public_access_block"].values())

    function = one(snapshot, "aws.lambda.function", "fn").config
    assert function["env_names"] == ["DB_PASSWORD", "STAGE"] and function["function_url"] == {
        "auth_type": "NONE"
    }
    assert function["policy"]["Statement"][0]["Principal"] == {"Service": "events.amazonaws.com"}
    balancer = one(snapshot, "aws.elbv2.load_balancer", "front").config
    assert balancer["targets"] == [{"type": "instance", "id": ids["instance"], "port": 8080}]
    assert balancer["listeners"][0]["port"] == 80 and balancer["listeners"][0]["redirect_https"] is False
    assert one(snapshot, "aws.rds.instance", "orders").config["encrypted"] is True
    assert one(snapshot, "aws.ssm.parameter").id == f"arn:aws:ssm:{REGION}:{A}:parameter/app/token"
    trail = one(snapshot, "aws.cloudtrail.trail").config
    assert trail["logging"] and trail["multi_region"]
    assert one(snapshot, "aws.config.recorder").config["recording"] is False
    assert one(snapshot, "aws.guardduty.detector").config["enabled"] is True


def test_no_secret_value_reaches_the_snapshot(aws: None) -> None:
    """Secrets, parameters, variables of functions and build projects, and parameters of stacks."""
    populate()
    snapshot = collect()
    assert SECRET_VALUE not in snapshot.model_dump_json()
    stack = one(snapshot, "aws.cloudformation.stack", "app")
    project = one(snapshot, "aws.codebuild.project", "build")
    assert stack.config == {"role": f"arn:aws:iam::{A}:role/deploy"}
    assert project.config == {"role": f"arn:aws:iam::{A}:role/build"}
    assert snapshot.accounts[0].listed_types == ["aws.cloudformation.stack", "aws.codebuild.project"]


def test_collected_account_yields_checks_and_paths(aws: None) -> None:
    populate()
    result = analyze(collect())
    labels = {
        (p.path.assurance, result.graph.nodes[p.path.start].label, result.graph.nodes[p.path.target].label)
        for p in result.paths
    }
    assert (
        Assurance.VALIDATED,
        "Internet (anyone)",
        "lab-data",
    ) not in labels  # KMS keeps anonymous readers out
    assert (Assurance.THEORETICAL, "Internet (anyone)", "lab-data") in labels  # SSH, then the instance role
    results = {
        (r.check_id, r.asset_id): r.status for r in run_checks(CheckContext(SnapshotIndex(result.snapshot)))
    }
    root = f"arn:aws:iam::{A}:root"
    assert results["cloudtrail-multi-region", root] is Status.PASS
    assert results["config-enabled", root] is Status.FAIL
    assert not [k for k, status in results.items() if status is Status.UNKNOWN]


def test_partial_page_failure_keeps_items_and_records_the_gap(
    aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = AwsSession(TARGET)
    reader = Reader(session, Snapshot(collected_at=AwsCollector([TARGET]).now))
    client = session.client("rds", REGION)

    class Pages:
        def paginate(self, **_: Any) -> Any:
            yield {"DBInstances": [{"n": 1}]}
            raise ClientError(
                {"Error": {"Code": "Throttling", "Message": "slow down"}}, "DescribeDBInstances"
            )

    monkeypatch.setattr(client, "get_paginator", lambda _: Pages())
    assert reader.listing(
        "rds", "describe_db_instances", "DBInstances", REGION, types=["aws.rds.instance"]
    ) == [{"n": 1}]
    assert reader.snapshot.gaps[0].code == "Throttling"


def test_sign_in_failures_stop_the_scan(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(CollectorError, match=f"belong to account {A}, expected 999999999999"):
        collect(AwsTarget(account_id="999999999999"))
    with pytest.raises(CollectorError, match="ProfileNotFound"):
        collect(AwsTarget(profile="does-not-exist"))
    refuse(monkeypatch, "GetCallerIdentity", code="InvalidClientTokenId")
    with pytest.raises(CollectorError, match="InvalidClientTokenId"):
        collect()


def test_regions_default_to_every_enabled_one(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    collector = AwsCollector([AwsTarget()])
    session = AwsSession(AwsTarget())
    assert len(collector._regions(Reader(session, Snapshot(collected_at=collector.now)))) > 10
    refuse(monkeypatch, "DescribeRegions")
    reader = Reader(session, Snapshot(collected_at=collector.now))
    assert collector._regions(reader) == [REGION] and reader.snapshot.gaps


# -- organisations ---------------------------------------------------------------------


@pytest.fixture
def organisation(aws: None) -> dict[str, str]:
    org = boto3.client("organizations")
    org_id = org.create_organization(FeatureSet="ALL")["Organization"]["Id"]
    root = org.list_roots()["Roots"][0]["Id"]
    org.enable_policy_type(RootId=root, PolicyType="SERVICE_CONTROL_POLICY")
    unit = org.create_organizational_unit(ParentId=root, Name="workloads")["OrganizationalUnit"]["Id"]
    member = org.create_account(AccountName="prod", Email="p@example.com")["CreateAccountStatus"]["AccountId"]
    org.move_account(AccountId=member, SourceParentId=root, DestinationParentId=unit)
    document = json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]}
    )
    scp = org.create_policy(Content=document, Description="d", Name="no-iam", Type="SERVICE_CONTROL_POLICY")[
        "Policy"
    ]["PolicySummary"]["Id"]
    org.attach_policy(PolicyId=scp, TargetId=unit)
    return {"id": org_id, "root": root, "unit": unit, "member": member}


def test_control_policies_of_members_come_from_the_management_account(organisation: dict[str, str]) -> None:
    member = organisation["member"]
    role = f"arn:aws:iam::{member}:role/OrganizationAccountAccessRole"
    snapshot = collect(TARGET, AwsTarget(role_arn=role, account_id=member, regions=(REGION,), name="prod"))
    accounts = {a.id: a for a in snapshot.accounts}
    assert accounts[A].org_state == "management" and accounts[member].org_state == "member"
    levels = accounts[member].scp_levels
    assert levels is not None
    assert [level.target for level in levels] == [organisation["root"], organisation["unit"], member]
    assert {p.name for p in levels[1].policies} == {"FullAWSAccess", "no-iam"}
    assert accounts[member].rcp_levels == []  # the policy type is not enabled
    assert {a.account_id for a in snapshot.assets} == {A, member}


def test_unreadable_control_policies_stay_unknown(
    organisation: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    refuse(monkeypatch, "ListRoots", code="AccessDeniedException")
    member = AwsTarget(role_arn=f"arn:aws:iam::{organisation['member']}:role/x", regions=(REGION,))
    account = collect(member).accounts[0]
    assert account.org_state == "member" and account.scp_levels is None and account.rcp_levels is None


def test_account_outside_an_organisation(aws: None) -> None:
    account: Callable[[], Any] = lambda: collect().accounts[0]  # noqa: E731
    assert (account().org_state, account().scp_levels) == ("none", [])


def test_unreadable_organisation_is_unknown(aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    refuse(monkeypatch, "DescribeOrganization", code="AccessDeniedException")
    snapshot = collect()
    assert snapshot.accounts[0].org_state == "unknown" and snapshot.accounts[0].scp_levels is None
    assert any(g.operation == "DescribeOrganization" for g in snapshot.gaps)
