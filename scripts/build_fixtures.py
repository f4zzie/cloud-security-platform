"""Author the demo organisation shipped in collectors/fixtures.

"Meridian Retail" is fictional. Account ids use repeated digits and addresses come from the
documentation ranges. Run after changing the scenario:

    uv run python scripts/build_fixtures.py
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

from analyzers.model import Snapshot
from collectors.authoring import SnapshotBuilder, acl, allow, deny, policy, rule, trust

OUTPUT = Path(__file__).resolve().parent.parent / "collectors" / "fixtures"
WEEK_1 = datetime(2026, 12, 7, 6, 0, tzinfo=UTC)
WEEK_2 = datetime(2026, 12, 14, 6, 0, tzinfo=UTC)

MANAGEMENT, PRODUCTION, DEVELOPMENT = "111111111111", "222222222222", "333333333333"
VENDOR, AUDITOR = "444444444444", "555555555555"
ORG = "o-meridian01"
GITHUB = "token.actions.githubusercontent.com"

OPEN_BLOCK = dict.fromkeys(
    ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"), False
)
KEY = {
    "id": "A1",
    "status": "Active",
    "created_at": "2026-10-20T00:00:00+00:00",
    "last_used_at": "2026-12-05T00:00:00+00:00",
}
OLD_KEY = {**KEY, "id": "Z9", "created_at": "2025-01-10T00:00:00+00:00"}


def _management(b: SnapshotBuilder) -> None:
    b.account(MANAGEMENT, "meridian-management", org_id=ORG, management=True, tags={"Environment": "production"},
              s3_public_access_block=dict.fromkeys(OPEN_BLOCK, True))  # fmt: skip
    b.role(
        "OrgAdministrators",
        trust(
            {"Federated": b.arn("iam", "saml-provider/MeridianSSO")},
            "sts:AssumeRoleWithSAML",
            Condition={"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}},
        ),
        attached=[b.admin_policy()],
    )
    b.role(
        "BillingReader", trust({"AWS": b.arn("iam", "root")}), inline={"billing": policy(allow("ce:Get*"))}
    )
    logs = b.bucket("meridian-org-logs", tags={"DataClassification": "internal"})
    b.asset("aws.cloudtrail.trail", b.arn("cloudtrail", "trail/org-trail"), name="org-trail", logging=True, multi_region=True,
            log_file_validation=True, kms_key_arn=None, s3_bucket=logs.rsplit(":", 1)[-1], organization_trail=True)  # fmt: skip
    b.asset("aws.guardduty.detector", b.arn("guardduty", "detector/mgmt"), name="mgmt", enabled=True)
    b.asset(
        "aws.config.recorder",
        b.arn("config", "recorder/default"),
        name="default",
        recording=True,
        all_supported=True,
    )
    b.asset(
        "aws.ec2.region_settings",
        b.arn("ec2", "region-settings"),
        name="us-east-1",
        ebs_encryption_by_default=True,
    )


def _production(b: SnapshotBuilder) -> None:
    guard = policy(
        deny(
            ["iam:AttachUserPolicy", "iam:PutUserPolicy", "cloudtrail:StopLogging", "cloudtrail:DeleteTrail"]
        )
    )
    b.account(PRODUCTION, "meridian-production", org_id=ORG, tags={"Environment": "production"},
              scps={"root": [], "ou-workloads": [("deny-user-policy-changes", guard)], "account": []})  # fmt: skip
    net = b.network("prod", "10.20")
    vpc = net["vpc"]

    # Batch subnet: open security group, but the subnet's own NACL refuses the internet.
    b.asset("aws.ec2.subnet", b.arn("ec2", "subnet/subnet-prod-batch"), name="subnet-prod-batch", vpc_id=vpc,
            cidr="10.20.3.0/24", map_public_ip=True)  # fmt: skip
    b.find(b.arn("ec2", "route-table/rtb-prod-public")).config["subnet_ids"].append("subnet-prod-batch")
    b.asset("aws.ec2.network_acl", b.arn("ec2", "network-acl/acl-batch"), name="acl-batch", vpc_id=vpc, is_default=False,
            subnet_ids=["subnet-prod-batch"], entries=[acl(100, "allow", "10.20.0.0/16"), acl(110, "allow", "203.0.113.0/24"),
            acl(100, "allow", egress=True)])  # fmt: skip

    lb = b.security_group("web-lb", vpc, [rule(443, "0.0.0.0/0")])
    web = b.security_group("web", vpc, [rule(8080, lb)])
    bastion = b.security_group("bastion", vpc, [rule(22, "0.0.0.0/0")])
    batch = b.security_group("batch", vpc, [rule(22, "0.0.0.0/0")])
    data = b.security_group("orders-db", vpc, [rule(5432, web)])

    # Data
    prod = {"Environment": "production"}
    payroll_key = b.key("payroll", policy(
        allow("kms:*", Principal={"AWS": b.arn("iam", "role/KeyAdministrators")}),
        allow(["kms:Decrypt", "kms:GenerateDataKey"], Principal={"AWS": b.arn("iam", "role/payroll-processor")}),
    ))  # fmt: skip
    b.key("orders", rotation_enabled=False)
    records = b.bucket("meridian-customer-records", tags={**prod, "DataClassification": "restricted"}, policy=policy(
        deny("s3:*", ["arn:aws:s3:::meridian-customer-records", "arn:aws:s3:::meridian-customer-records/*"], Sid="OnlyReleaseManager",
             Principal="*", Condition={"ArnNotEquals": {"aws:PrincipalArn": b.arn("iam", "role/release-manager")},
                                       "Bool": {"aws:PrincipalIsAWSService": "false"}}),
    ))  # fmt: skip
    exports = b.bucket("meridian-partner-exports", tags={**prod, "DataClassification": "confidential"})
    b.bucket("meridian-legacy-exports", tags={**prod, "DataClassification": "confidential"}, public_access_block=OPEN_BLOCK,
             versioning="Disabled", logging=False,
             policy=policy(allow("s3:GetObject", "arn:aws:s3:::meridian-legacy-exports/*", Sid="PublicRead", Principal="*")))  # fmt: skip
    b.bucket("meridian-press-kit", tags={**prod, "DataClassification": "public"}, public_access_block=OPEN_BLOCK,
             policy=policy(allow("s3:GetObject", "arn:aws:s3:::meridian-press-kit/*", Sid="PublicRead", Principal="*")))  # fmt: skip
    b.bucket("meridian-invoices", tags={**prod, "DataClassification": "internal"},
             policy=policy(allow("s3:GetObject", "arn:aws:s3:::meridian-invoices/*", Sid="OldPublicRead", Principal="*")))  # fmt: skip
    finance = b.bucket("meridian-finance-reports", tags={**prod, "DataClassification": "restricted"})
    payroll = b.bucket("meridian-payroll", tags={**prod, "DataClassification": "restricted"},
                       encryption={"algorithm": "aws:kms", "kms_key_arn": payroll_key})  # fmt: skip
    b.bucket("meridian-build-cache", tags={**prod, "DataClassification": "internal"}, versioning="Disabled")
    master = b.secret("orders-db-master", tags=prod, rotation_enabled=False)
    b.secret("payment-gateway", tags={**prod, "DataClassification": "restricted"})
    b.parameter("orders/feature-flags", "String", tags=prod)
    b.database("orders", [net["private"]], [data], tags={**prod, "DataClassification": "restricted"},
               master_user_secret_arn=master, backup_retention_days=3)  # fmt: skip

    # Workloads
    web_role = b.role("web-app", profile=True, inline={"app": policy(
        allow("secretsmanager:GetSecretValue", master), allow("s3:GetObject", "arn:aws:s3:::meridian-build-cache/*"))})  # fmt: skip
    ops_role = b.role("ops-automation", profile=True, inline={"automation": policy(
        allow(["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:GetFunction"]),
        allow("iam:PassRole", b.arn("iam", "role/*")), allow("ec2:Describe*"))})  # fmt: skip
    b.role("deploy-admin", trust({"Service": ["lambda.amazonaws.com"]}), attached=[b.admin_policy()])
    batch_role = b.role(
        "batch-worker",
        profile=True,
        inline={"batch": policy(allow(["s3:GetObject", "s3:PutObject"], f"{finance}/*"))},
    )
    web_1 = b.instance(
        "web-1", net["private"], [web], role=web_role, private_ip="10.20.2.11", ssm_managed=True, tags=prod
    )
    web_2 = b.instance(
        "web-2", net["private"], [web], role=web_role, private_ip="10.20.2.12", ssm_managed=True, tags=prod
    )
    b.instance("bastion", net["public"], [bastion], role=ops_role, public_ip="198.51.100.20", private_ip="10.20.1.20", tags=prod,
               imds={"http_tokens": "optional", "http_endpoint": "enabled", "hop_limit": 2})  # fmt: skip
    b.instance(
        "batch-1",
        "subnet-prod-batch",
        [batch],
        role=batch_role,
        public_ip="198.51.100.30",
        private_ip="10.20.3.30",
        tags=prod,
    )
    b.load_balancer("storefront", [net["public"]], [lb], [443], [(web_1, 8080), (web_2, 8080)])
    for name, encrypted in (("web-1-root", True), ("web-2-root", True), ("bastion-root", False)):
        b.asset(
            "aws.ec2.volume",
            b.arn("ec2", f"volume/vol-{name}"),
            name=name,
            encrypted=encrypted,
            attached=True,
        )

    lambda_trust = trust({"Service": "lambda.amazonaws.com"})
    feedback = b.role(
        "feedback-form",
        lambda_trust,
        inline={"store": policy(allow(["s3:GetObject", "s3:PutObject"], f"{exports}/*"))},
    )
    form = b.arn("lambda", "function:feedback-form")
    b.function("feedback-form", feedback, tags=prod, function_url={"auth_type": "NONE", "cors_origins": ["*"]}, policy=policy(
        allow("lambda:InvokeFunctionUrl", form, Sid="PublicUrl", Principal="*", Condition={"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}),
        allow("lambda:InvokeFunction", form, Sid="PublicInvoke", Principal="*", Condition={"Bool": {"lambda:InvokedViaFunctionUrl": "true"}}),
    ))  # fmt: skip
    invoice_role = b.role(
        "invoice-export", lambda_trust, inline={"read": policy(allow("s3:GetObject", f"{finance}/*"))}
    )
    b.function(
        "invoice-export",
        invoice_role,
        tags=prod,
        runtime="python3.8",
        env_names=["REPORT_BUCKET", "SMTP_PASSWORD"],
    )

    # People and third parties
    b.group(
        "Support",
        inline={
            "self-service": policy(
                allow(["iam:AttachUserPolicy", "iam:PutUserPolicy"], b.arn("iam", "user/*"))
            )
        },
    )
    b.user(
        "support-olga",
        groups=[b.arn("iam", "group/Support")],
        access_keys=[KEY],
        password_enabled=True,
        mfa_devices=1,
    )
    b.user("helpdesk-tom", password_enabled=True, mfa_devices=0,
           inline={"run-commands": policy(allow("ssm:SendCommand", "*"))})  # fmt: skip
    b.user("contractor-raj", access_keys=[OLD_KEY], inline={"functions": policy(
        allow(["lambda:UpdateFunctionCode", "lambda:ListFunctions"], b.arn("lambda", "function:*")))})  # fmt: skip
    b.role(
        "payroll-processor",
        lambda_trust,
        inline={"payroll": policy(allow("s3:*", [payroll, f"{payroll}/*"]))},
    )
    b.role("KeyAdministrators", trust({"AWS": b.arn("iam", "root")}), inline={"kms": policy(allow("kms:*"))})
    reporting = b.role("reporting", trust({"AWS": b.arn("iam", "root")}), inline={"buckets": policy(
        allow("s3:GetObject", [f"{payroll}/*", f"{records}/*"]))})  # fmt: skip
    b.user("analyst-mia", access_keys=[KEY], inline={"assume": policy(allow("sts:AssumeRole", reporting))})
    b.role("release-manager", trust({"AWS": f"arn:aws:iam::{DEVELOPMENT}:root"}),
           inline={"release": policy(allow("s3:*", [records, f"{records}/*"]), allow("lambda:UpdateFunctionConfiguration", form))})  # fmt: skip
    b.role("vendor-monitoring", trust({"AWS": f"arn:aws:iam::{VENDOR}:root"}),
           inline={"monitor": policy(allow(["cloudwatch:Get*", "ec2:Describe*"]), allow(["s3:GetObject", "s3:ListBucket"], "arn:aws:s3:::meridian-partner-*"))})  # fmt: skip
    b.role("external-audit", trust({"AWS": f"arn:aws:iam::{AUDITOR}:root"}, Condition={"StringEquals": {"sts:ExternalId": "mrd-7731"}}),
           inline={"audit": policy(allow("s3:GetObject", f"{finance}/*"))})  # fmt: skip

    b.asset("aws.guardduty.detector", b.arn("guardduty", "detector/prod"), name="prod", enabled=True)
    b.asset(
        "aws.config.recorder",
        b.arn("config", "recorder/default"),
        name="default",
        recording=True,
        all_supported=True,
    )
    b.asset("aws.cloudtrail.trail", b.arn("cloudtrail", "trail/prod-trail"), name="prod-trail", logging=True, multi_region=True,
            log_file_validation=False, kms_key_arn=None, s3_bucket="meridian-org-logs", organization_trail=False)  # fmt: skip
    b.asset(
        "aws.ec2.region_settings",
        b.arn("ec2", "region-settings"),
        name="us-east-1",
        ebs_encryption_by_default=False,
    )


def _development(b: SnapshotBuilder) -> None:
    b.account(DEVELOPMENT, "meridian-development", org_id=ORG, tags={"Environment": "development"}, root_mfa=False,
              scps={"root": [], "ou-sandbox": [], "account": []}, password_policy=None)  # fmt: skip
    net = b.network("dev", "10.30")
    lab = b.security_group("lab", net["vpc"], [rule(22, "10.30.0.0/16"), rule(3389, "0.0.0.0/0")])
    provider = b.arn("iam", f"oidc-provider/{GITHUB}")
    b.asset("aws.iam.oidc_provider", provider, name=GITHUB, url=GITHUB, client_ids=["sts.amazonaws.com"])
    release = f"arn:aws:iam::{PRODUCTION}:role/release-manager"
    b.role("ci-deploy", trust({"Federated": provider}, "sts:AssumeRoleWithWebIdentity",
                              Condition={"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}}),
           inline={"release": policy(allow("sts:AssumeRole", release))})  # fmt: skip
    b.role("ci-docs", trust({"Federated": provider}, "sts:AssumeRoleWithWebIdentity",
                            Condition={"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"},
                                       "StringLike": {f"{GITHUB}:sub": "repo:meridian-retail/*"}}),
           inline={"publish": policy(allow("s3:PutObject", "arn:aws:s3:::meridian-dev-docs/*"))})  # fmt: skip

    team = b.managed_policy("DeveloperAccess", policy(
        allow(["ec2:Describe*", "s3:List*", "logs:*"]), allow("iam:CreatePolicyVersion", b.arn("iam", "policy/DeveloperAccess"))), versions=3)  # fmt: skip
    b.group("Developers", attached=[team])
    b.user(
        "dev-anna",
        groups=[b.arn("iam", "group/Developers")],
        access_keys=[OLD_KEY],
        password_enabled=True,
        mfa_devices=1,
    )
    limit = b.managed_policy(
        "DeveloperBoundary", policy(allow(["s3:*", "ec2:*", "logs:*", "iam:Get*", "iam:PutUserPolicy"]))
    )
    b.user("dev-ben", access_keys=[KEY], boundary=limit, inline={"iam": policy(allow("iam:*"))})
    b.user("build-agent", access_keys=[], inline={"build": policy(allow("ecr:*"))})
    lab_role = b.role(
        "lab", profile=True, inline={"lab": policy(allow("s3:*", "arn:aws:s3:::meridian-dev-*"))}
    )
    b.instance("lab-1", net["public"], [lab], role=lab_role, public_ip="198.51.100.40", private_ip="10.30.1.40",
               imds={"http_tokens": "optional", "http_endpoint": "disabled", "hop_limit": 1})  # fmt: skip
    b.bucket(
        "meridian-dev-docs", tags={"DataClassification": "internal"}, versioning="Disabled", logging=False
    )
    b.bucket(
        "meridian-dev-test-data", tags={"DataClassification": "confidential"}, encryption=None, logging=False
    )
    b.asset(
        "aws.ec2.volume", b.arn("ec2", "volume/vol-lab-1"), name="lab-1-root", encrypted=False, attached=True
    )
    b.asset(
        "aws.ec2.region_settings",
        b.arn("ec2", "region-settings"),
        name="us-east-1",
        ebs_encryption_by_default=False,
    )
    # The scanner role was not allowed to read these in development.
    b.gap("rds", "DescribeDBInstances", "aws.rds.instance")
    b.gap("guardduty", "ListDetectors", "aws.guardduty.detector")
    b.gap("cloudtrail", "DescribeTrails", "aws.cloudtrail.trail")
    b.gap("config", "DescribeConfigurationRecorders", "aws.config.recorder")


def week_1() -> Snapshot:
    b = SnapshotBuilder(WEEK_1, description="Fictional organisation 'Meridian Retail', first scan")
    _management(b)
    _production(b)
    _development(b)
    return b.snapshot


def week_2() -> Snapshot:
    """A week later: two problems fixed, one new one introduced."""
    b = SnapshotBuilder(WEEK_2, description="Fictional organisation 'Meridian Retail', one week later")
    _management(b)
    _production(b)
    _development(b)
    b.use(PRODUCTION)
    legacy = b.find("arn:aws:s3:::meridian-legacy-exports")
    legacy.config.update(policy=None, public_access_block=dict.fromkeys(OPEN_BLOCK, True))
    b.find(b.arn("ec2", "security-group/sg-bastion")).config["ingress"] = [rule(22, "203.0.113.0/24")]
    # New: a debugging role that any IAM identity of the account may assume.
    debug = b.role("incident-debug", trust({"AWS": b.arn("iam", "root")}), attached=[b.admin_policy()])
    b.find(b.arn("iam", "user/contractor-raj")).config["inline_policies"].append(
        {"name": "incident", "document": policy(allow("sts:AssumeRole", debug))}
    )
    return b.snapshot


FIXTURES = {"meridian-week-1": week_1, "meridian-week-2": week_2}


def render(snapshot: Snapshot) -> str:
    return snapshot.model_dump_json(indent=1) + "\n"


def main() -> int:
    OUTPUT.mkdir(exist_ok=True)
    for name, build in FIXTURES.items():
        snapshot = build()
        (OUTPUT / f"{name}.json").write_text(render(snapshot), encoding="utf-8")
        print(f"{name}: {len(snapshot.assets)} assets in {len(snapshot.accounts)} accounts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
