"""Builder for authored snapshots: the shipped demo organisation and the test suite.

Defaults describe a well-configured resource, so a fixture only states what is unusual.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from analyzers.model import Account, Asset, CoverageGap, NamedPolicy, PolicyLevel, Snapshot

ALLOW_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def trust(principal: Any, action: str = "sts:AssumeRole", **extra: Any) -> dict[str, Any]:
    return policy({"Effect": "Allow", "Principal": principal, "Action": action, **extra})


def rule(ports: int | tuple[int, int] | None, *peers: str, protocol: str = "tcp") -> dict[str, Any]:
    """A security group rule; peers are CIDRs or security group ids."""
    low, high = (None, None) if ports is None else (ports, ports) if isinstance(ports, int) else ports
    return {
        "protocol": "-1" if ports is None else protocol,
        "from_port": low,
        "to_port": high,
        "cidrs": [p for p in peers if "." in p],
        "ipv6_cidrs": [p for p in peers if ":" in p],
        "sg_refs": [p for p in peers if p.startswith("sg-")],
        "prefix_lists": [p for p in peers if p.startswith("pl-")],
    }


def acl(
    number: int,
    action: str,
    cidr: str = "0.0.0.0/0",
    ports: tuple[int, int] | None = None,
    egress: bool = False,
) -> dict[str, Any]:
    low, high = ports or (None, None)
    return {
        "rule": number,
        "egress": egress,
        "protocol": "-1" if ports is None else "6",
        "action": action,
        "cidr": cidr if "." in cidr else None,
        "ipv6_cidr": cidr if ":" in cidr else None,
        "from_port": low,
        "to_port": high,
    }


OPEN_ACL = [acl(100, "allow"), acl(100, "allow", egress=True)]


# An organisation written here is complete unless a gap says otherwise.
LATER_TYPES = ("aws.cloudformation.stack", "aws.codebuild.project")


class SnapshotBuilder:
    def __init__(self, collected_at: datetime, region: str = "us-east-1", description: str = "") -> None:
        self.region = region
        self.snapshot = Snapshot(
            collected_at=collected_at,
            regions=[region],
            description=description,
            source="fixture",
            synthetic=True,
        )
        self.account_id = ""

    # -- accounts ---------------------------------------------------------------

    def account(
        self,
        account_id: str,
        name: str = "",
        *,
        org_id: str | None = None,
        management: bool = False,
        scps: dict[str, list[tuple[str, dict[str, Any]]]] | None = None,
        rcps: dict[str, list[tuple[str, dict[str, Any]]]] | None = None,
        tags: dict[str, str] | None = None,
        listed_types: tuple[str, ...] = LATER_TYPES,
        **config: Any,
    ) -> str:
        """Add an account and make it current. ``scps`` maps a level to extra (name, document)
        policies; AWS's FullAWSAccess is present at every level."""

        def levels(extra: dict[str, list[tuple[str, dict[str, Any]]]] | None, base: str) -> list[PolicyLevel]:
            return [
                PolicyLevel(
                    target=target,
                    policies=[
                        NamedPolicy(name=base, document=ALLOW_ALL),
                        *(NamedPolicy(name=n, document=d) for n, d in policies),
                    ],
                )
                for target, policies in (extra or {"root": [], "account": []}).items()
            ]

        self.snapshot.accounts.append(
            Account(
                id=account_id,
                name=name,
                org_state="management" if management else "member" if org_id else "none",
                org_id=org_id,
                scp_levels=levels(scps, "FullAWSAccess") if org_id else [],
                rcp_levels=levels(rcps, "RCPFullAWSAccess") if org_id else [],
                listed_types=list(listed_types),
            )
        )
        self.account_id = account_id
        defaults = {
            "root_mfa": True,
            "root_access_keys": 0,
            "password_policy": {
                "minimum_length": 14,
                "reuse_prevention": 24,
                "require_symbols": True,
                "require_numbers": True,
                "require_uppercase": True,
                "require_lowercase": True,
                "max_age_days": None,
            },
            "s3_public_access_block": None,
        }
        self.asset("aws.account", self.arn("iam", "root"), name=name, tags=tags, **{**defaults, **config})
        return account_id

    def use(self, account_id: str) -> None:
        self.account_id = account_id

    # -- generic ----------------------------------------------------------------

    def arn(self, service: str, resource: str) -> str:
        region = "" if service in ("iam", "s3") else self.region
        account = "" if service == "s3" else self.account_id
        return f"arn:aws:{service}:{region}:{account}:{resource}"

    def asset(
        self,
        asset_type: str,
        asset_id: str,
        *,
        name: str = "",
        tags: dict[str, str] | None = None,
        unknown: dict[str, str] | None = None,
        **config: Any,
    ) -> str:
        is_global = asset_type.startswith("aws.iam") or asset_type == "aws.account"
        self.snapshot.assets.append(
            Asset(
                id=asset_id,
                type=asset_type,
                account_id=self.account_id,
                region="global" if is_global else self.region,
                name=name,
                tags=tags or {},
                config={k: v for k, v in config.items() if k not in (unknown or {})},
                unknown=unknown or {},
            )
        )
        return asset_id

    def find(self, asset_id: str) -> Asset:
        return next(a for a in self.snapshot.assets if a.id == asset_id)

    def gap(self, service: str, operation: str, *asset_types: str, **extra: Any) -> None:
        self.snapshot.gaps.append(
            CoverageGap(
                account_id=self.account_id,
                region=extra.pop("region", self.region),
                service=service,
                operation=operation,
                code=extra.pop("code", "AccessDenied"),
                message=extra.pop("message", f"not authorized to perform {service}:{operation}"),
                asset_types=list(asset_types),
                **extra,
            )
        )

    # -- IAM --------------------------------------------------------------------

    def _entity(self, inline: dict[str, Any] | None, attached: list[str] | None) -> dict[str, Any]:
        return {
            "inline_policies": [{"name": n, "document": d} for n, d in (inline or {}).items()],
            "attached_policies": attached or [],
        }

    def user(
        self,
        name: str,
        *,
        inline: dict[str, Any] | None = None,
        attached: list[str] | None = None,
        groups: list[str] | None = None,
        **config: Any,
    ) -> str:
        defaults = {
            "groups": groups or [],
            "boundary": None,
            "access_keys": [],
            "password_enabled": False,
            "mfa_devices": 0,
            "last_accessed": None,
            "path": "/",
        }
        tags = config.pop("tags", None)
        return self.asset(
            "aws.iam.user", self.arn("iam", f"user/{name}"), name=name, tags=tags,
            **{**defaults, **self._entity(inline, attached), **config},
        )  # fmt: skip

    def group(
        self, name: str, *, inline: dict[str, Any] | None = None, attached: list[str] | None = None
    ) -> str:
        return self.asset(
            "aws.iam.group", self.arn("iam", f"group/{name}"), name=name, **self._entity(inline, attached)
        )

    def role(
        self,
        name: str,
        trust_policy: dict[str, Any] | None = None,
        *,
        inline: dict[str, Any] | None = None,
        attached: list[str] | None = None,
        profile: bool = False,
        **config: Any,
    ) -> str:
        defaults = {
            "trust_policy": trust_policy or trust({"Service": "ec2.amazonaws.com"}),
            "boundary": None,
            "service_linked": False,
            "instance_profiles": [self.arn("iam", f"instance-profile/{name}")] if profile else [],
            "last_accessed": None,
            "last_used_at": None,
            "path": "/",
        }
        tags, unknown = config.pop("tags", None), config.pop("unknown", None)
        return self.asset(
            "aws.iam.role", self.arn("iam", f"role/{name}"), name=name, tags=tags, unknown=unknown,
            **{**defaults, **self._entity(inline, attached), **config},
        )  # fmt: skip

    def managed_policy(self, name: str, document: dict[str, Any], versions: int = 1) -> str:
        return self.asset(
            "aws.iam.policy",
            self.arn("iam", f"policy/{name}"),
            name=name,
            document=document,
            versions=[{"id": f"v{i}", "is_default": i == versions} for i in range(1, versions + 1)],
            aws_managed=False,
        )

    def admin_policy(self) -> str:
        if not any(a.id == ADMIN_ARN for a in self.snapshot.assets):
            self.asset(
                "aws.iam.policy", ADMIN_ARN, name="AdministratorAccess", document=ALLOW_ALL,
                versions=[{"id": "v1", "is_default": True}], aws_managed=True,
            )  # fmt: skip
        return ADMIN_ARN

    # -- network ----------------------------------------------------------------

    def network(
        self, tag: str = "a", cidr: str = "10.0", *, acls: list[dict[str, Any]] | None = None
    ) -> dict[str, str]:
        """A VPC with a public and a private subnet, gateway, route tables and a default NACL."""
        vpc, igw = f"vpc-{tag}", f"igw-{tag}"
        public, private = f"subnet-{tag}-public", f"subnet-{tag}-private"
        self.asset("aws.ec2.vpc", self.arn("ec2", f"vpc/{vpc}"), name=vpc, cidr=f"{cidr}.0.0/16",
                   is_default=False, flow_logs=True)  # fmt: skip
        self.asset(
            "aws.ec2.internet_gateway", self.arn("ec2", f"internet-gateway/{igw}"), name=igw, vpc_ids=[vpc]
        )
        for name, third in ((public, 1), (private, 2)):
            self.asset("aws.ec2.subnet", self.arn("ec2", f"subnet/{name}"), name=name, vpc_id=vpc,
                       cidr=f"{cidr}.{third}.0/24", map_public_ip=False)  # fmt: skip
        local = {"destination": f"{cidr}.0.0/16", "target": "local", "state": "active"}
        default = {"destination": "0.0.0.0/0", "target": igw, "state": "active"}
        self.asset("aws.ec2.route_table", self.arn("ec2", f"route-table/rtb-{tag}-public"), name=f"rtb-{tag}-public",
                   vpc_id=vpc, main=False, subnet_ids=[public], routes=[local, default])  # fmt: skip
        self.asset("aws.ec2.route_table", self.arn("ec2", f"route-table/rtb-{tag}-main"), name=f"rtb-{tag}-main",
                   vpc_id=vpc, main=True, subnet_ids=[], routes=[local])  # fmt: skip
        self.asset("aws.ec2.network_acl", self.arn("ec2", f"network-acl/acl-{tag}"), name=f"acl-{tag}", vpc_id=vpc,
                   is_default=True, subnet_ids=[public, private], entries=acls or OPEN_ACL)  # fmt: skip
        return {"vpc": vpc, "public": public, "private": private, "igw": igw}

    def security_group(
        self, name: str, vpc: str, ingress: list[dict[str, Any]], egress: list[dict[str, Any]] | None = None
    ) -> str:
        group_id = f"sg-{name}"
        self.asset(
            "aws.ec2.security_group", self.arn("ec2", f"security-group/{group_id}"), name=name, vpc_id=vpc,
            ingress=ingress, egress=[rule(None, "0.0.0.0/0")] if egress is None else egress,
        )  # fmt: skip
        return group_id

    # -- workloads --------------------------------------------------------------

    def instance(
        self,
        name: str,
        subnet: str,
        groups: list[str],
        *,
        role: str | None = None,
        public_ip: str | None = None,
        private_ip: str = "10.0.1.10",
        **config: Any,
    ) -> str:
        profile = role.replace(":role/", ":instance-profile/") if role else None
        defaults = {
            "state": "running",
            "instance_profile_arn": profile,
            "imds": {"http_tokens": "required", "http_endpoint": "enabled", "hop_limit": 1},
            "ssm_managed": False,
            "network_interfaces": [
                {
                    "id": f"eni-{name}",
                    "subnet_id": subnet,
                    "private_ip": private_ip,
                    "public_ip": public_ip,
                    "ipv6": None,
                    "security_groups": groups,
                }
            ],
        }
        tags = config.pop("tags", None)
        return self.asset("aws.ec2.instance", self.arn("ec2", f"instance/i-{name}"), name=name, tags=tags,
                          **{**defaults, **config})  # fmt: skip

    def function(self, name: str, role: str, **config: Any) -> str:
        defaults: dict[str, Any] = {
            "role_arn": role,
            "policy": None,
            "function_url": None,
            "env_names": [],
            "runtime": "python3.13",
            "vpc_id": None,
        }
        tags = config.pop("tags", None)
        return self.asset("aws.lambda.function", self.arn("lambda", f"function:{name}"), name=name, tags=tags,
                          **{**defaults, **config})  # fmt: skip

    def load_balancer(
        self, name: str, subnets: list[str], groups: list[str], ports: list[int], targets: list[tuple[str, int]],
        **config: Any,
    ) -> str:  # fmt: skip
        defaults = {
            "scheme": "internet-facing",
            "lb_type": "application",
            "subnet_ids": subnets,
            "security_groups": groups,
            "listeners": [{"port": p, "protocol": "HTTPS" if p == 443 else "HTTP", "redirect_https": False,
                           "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06" if p == 443 else None}
                          for p in ports],
            "targets": [{"type": "instance", "id": t.rsplit("/", 1)[-1], "port": p} for t, p in targets],
            "access_logs": True,
        }  # fmt: skip
        kind = "net" if config.get("lb_type") == "network" else "app"
        return self.asset(
            "aws.elbv2.load_balancer", self.arn("elasticloadbalancing", f"loadbalancer/{kind}/{name}/1"), name=name,
            **{**defaults, **config},
        )  # fmt: skip

    # -- data -------------------------------------------------------------------

    def bucket(self, name: str, *, tags: dict[str, str] | None = None, **config: Any) -> str:
        block = dict.fromkeys(
            ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"),
            True,
        )
        defaults: dict[str, Any] = {
            "policy": None,
            "acl_grants": [],
            "object_ownership": "BucketOwnerEnforced",
            "public_access_block": block,
            "encryption": {"algorithm": "AES256", "kms_key_arn": None},
            "versioning": "Enabled",
            "logging": True,
        }
        return self.asset("aws.s3.bucket", f"arn:aws:s3:::{name}", name=name, tags=tags,
                          unknown=config.pop("unknown", None), **{**defaults, **config})  # fmt: skip

    def stack(self, name: str, role: str | None = None, **config: Any) -> str:
        arn = self.arn("cloudformation", f"stack/{name}/0f000000-0000-0000-0000-000000000001")
        return self.asset("aws.cloudformation.stack", arn, name=name, role=role, **config)

    def build_project(self, name: str, role: str, **config: Any) -> str:
        arn = self.arn("codebuild", f"project/{name}")
        return self.asset("aws.codebuild.project", arn, name=name, role=role, **config)

    def key(self, name: str, key_policy: dict[str, Any] | None = None, **config: Any) -> str:
        root = allow("kms:*", Principal={"AWS": self.arn("iam", "root")})
        defaults = {
            "policy": key_policy or policy(root),
            "manager": "CUSTOMER",
            "state": "Enabled",
            "rotation_enabled": True,
            "spec": "SYMMETRIC_DEFAULT",
        }
        return self.asset("aws.kms.key", self.arn("kms", f"key/{name}"), name=name, **{**defaults, **config})

    def secret(self, name: str, **config: Any) -> str:
        defaults: dict[str, Any] = {
            "policy": None,
            "kms_key_arn": None,
            "rotation_enabled": True,
            "last_accessed_at": self.snapshot.collected_at.isoformat(),
        }
        tags = config.pop("tags", None)
        return self.asset("aws.secretsmanager.secret", self.arn("secretsmanager", f"secret:{name}-AbCdEf"), name=name,
                          tags=tags, **{**defaults, **config})  # fmt: skip

    def parameter(self, name: str, parameter_type: str = "SecureString", **config: Any) -> str:
        tags = config.pop("tags", None)
        return self.asset("aws.ssm.parameter", self.arn("ssm", f"parameter/{name}"), name=name, tags=tags,
                          **{"parameter_type": parameter_type, "kms_key_arn": None, **config})  # fmt: skip

    def database(self, name: str, subnets: list[str], groups: list[str], **config: Any) -> str:
        defaults = {
            "engine": "postgres",
            "port": 5432,
            "publicly_accessible": False,
            "subnet_ids": subnets,
            "security_groups": groups,
            "encrypted": True,
            "backup_retention_days": 7,
            "deletion_protection": True,
            "multi_az": True,
            "auto_minor_version_upgrade": True,
            "master_user_secret_arn": None,
        }
        tags = config.pop("tags", None)
        return self.asset("aws.rds.instance", self.arn("rds", f"db:{name}"), name=name, tags=tags,
                          **{**defaults, **config})  # fmt: skip
