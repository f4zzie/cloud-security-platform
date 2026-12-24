"""Compute and network checks."""

from __future__ import annotations

from typing import Any

from analyzers.checks.aws_data import SECRET_NAME
from analyzers.checks.framework import CheckContext, Verdict, check, failed, passed, unknown
from analyzers.iam.tri import Tri
from analyzers.model import Asset
from analyzers.network import format_ports, instance_endpoints

EC2_GUIDE = "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/"
VPC_GUIDE = "https://docs.aws.amazon.com/vpc/latest/userguide/"
LAMBDA_GUIDE = "https://docs.aws.amazon.com/lambda/latest/dg/"
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM"}
DATA_PORTS = {
    1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}  # fmt: skip
ANYWHERE = ("0.0.0.0/0", "::/0")
# Lambda Developer Guide, "Lambda runtimes", read 2026-12-23. A runtime in neither set is
# newer than this list and reported as unknown.
SUPPORTED_RUNTIMES = frozenset(
    """
    nodejs26.x nodejs24.x nodejs22.x python3.15 python3.14 python3.13 python3.12 python3.11 java25 java21 java17.al2023 java11.al2023
    java8.al2023 java17 java11 java8.al2 dotnet10 ruby4.0 ruby3.4 ruby3.3 provided.al2023
    """.split()
)
DEPRECATED_RUNTIMES = frozenset(
    """
    nodejs nodejs4.3 nodejs6.10 nodejs8.10 nodejs10.x nodejs12.x nodejs14.x nodejs16.x nodejs18.x nodejs20.x
    python2.7 python3.6 python3.7 python3.8 python3.9 python3.10 ruby2.5 ruby2.7 ruby3.2 java8 go1.x provided
    provided.al2 dotnetcore1.0 dotnetcore2.0 dotnetcore2.1 dotnetcore3.1 dotnet5.0 dotnet6 dotnet7 dotnet8
    """.split()
)


def _open_ports(asset: Asset, wanted: dict[int, str]) -> list[str]:
    found = []
    for rule in asset.config["ingress"]:
        if not any(c in ANYWHERE for c in [*rule.get("cidrs", []), *rule.get("ipv6_cidrs", [])]):
            continue
        everything = str(rule["protocol"]) == "-1"
        if not everything and str(rule["protocol"]) not in ("tcp", "6"):
            continue
        low, high = (
            (0, 65535)
            if everything or rule["from_port"] in (None, -1)
            else (rule["from_port"], rule["to_port"])
        )
        found += [f"{name} ({port})" for port, name in wanted.items() if low <= port <= high]
    return list(dict.fromkeys(found))


@check(
    "ec2-imdsv2", "Instances require IMDSv2", "aws.ec2.instance", "medium", reads=["imds"], cis="5.6",
    rationale="IMDSv1 answers simple GET requests, so a request forgery flaw in an application exposes the role's credentials.",
    remediation="Set the metadata options to require tokens.", reference=EC2_GUIDE + "configuring-instance-metadata-service.html",
    cli="aws ec2 modify-instance-metadata-options --instance-id <instance> --http-tokens required",
    terraform='resource "aws_instance" "this" {\n  metadata_options {\n    http_tokens = "required"\n  }\n}',
)  # fmt: skip
def imdsv2(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.get("state") == "terminated":
        return None
    imds = asset.config["imds"] or {}
    if imds.get("http_endpoint") == "disabled":
        return passed("the metadata service is disabled")
    return (
        passed("IMDSv2 is required")
        if imds.get("http_tokens") == "required"
        else failed("IMDSv1 is accepted")
    )


@check(
    "ec2-admin-port-reachable", "Administration ports are not reachable from the internet", "aws.ec2.instance", "high",
    reads=["network_interfaces", "state"],
    rationale="Unlike a security group check, this result considers address, routes and network ACLs: the port really is reachable.",
    remediation="Close the port and use Systems Manager Session Manager.",
    reference="https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html",
)  # fmt: skip
def admin_reachable(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.config["state"] != "running":
        return None
    open_questions: list[str] = []
    for endpoint in instance_endpoints(asset, public_only=True):
        reach = ctx.network.from_internet(endpoint)
        ports = [
            f"{n} ({p})" for p, n in ADMIN_PORTS.items() if any(low <= p <= high for low, high in reach.ports)
        ]
        if ports and reach.state is Tri.TRUE:
            return failed(f"reachable from the internet: {', '.join(ports)}", evidence=reach.evidence)
        if reach.state is Tri.UNKNOWN:
            open_questions.extend(reach.requirements)
    if open_questions:
        return unknown("reachability depends on data that could not be read", requirements=open_questions)
    return passed("no administration port is reachable")


@check(
    "ec2-sg-admin-ports", "Security groups do not open administration ports to everyone", "aws.ec2.security_group", "medium",
    reads=["ingress"], cis="5.2", rationale="The rule exposes every instance that uses the group and gets a public address.",
    remediation="Limit the source to known addresses, or remove the rule and use Session Manager.",
    reference=VPC_GUIDE + "vpc-security-groups.html",
)  # fmt: skip
def sg_admin(asset: Asset, ctx: CheckContext) -> Verdict:
    ports = _open_ports(asset, ADMIN_PORTS)
    return (
        failed(f"open to everyone: {', '.join(ports)}", ports=ports)
        if ports
        else passed("closed to the internet")
    )


@check(
    "ec2-sg-data-ports", "Security groups do not open database ports to everyone", "aws.ec2.security_group", "high", reads=["ingress"],
    rationale="Databases and caches are not built to face the internet.", remediation="Allow only the application's security group.",
    reference=VPC_GUIDE + "vpc-security-groups.html",
)  # fmt: skip
def sg_data(asset: Asset, ctx: CheckContext) -> Verdict:
    ports = _open_ports(asset, DATA_PORTS)
    return (
        failed(f"open to everyone: {', '.join(ports)}", ports=ports)
        if ports
        else passed("closed to the internet")
    )


@check(
    "ec2-sg-all-traffic", "Security groups do not allow all traffic from everyone", "aws.ec2.security_group", "high", reads=["ingress"],
    rationale="Every service on the instances is exposed, including ones nobody intended to publish.",
    remediation="Open only the ports the service needs.", reference=VPC_GUIDE + "vpc-security-groups.html",
)  # fmt: skip
def sg_all(asset: Asset, ctx: CheckContext) -> Verdict:
    wide = [
        r for r in asset.config["ingress"]
        if str(r["protocol"]) == "-1" and any(c in ANYWHERE for c in [*r.get("cidrs", []), *r.get("ipv6_cidrs", [])])
    ]  # fmt: skip
    return failed("all traffic is allowed from everyone") if wide else passed("no such rule")


@check(
    "ec2-default-sg", "Default security groups allow nothing", "aws.ec2.security_group", "low", reads=["ingress", "egress"], cis="5.4",
    rationale="Resources created without a group land in the default one.", remediation="Remove every rule from the default group.",
    reference=VPC_GUIDE + "default-security-group.html",
)  # fmt: skip
def default_sg(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.name != "default":
        return None
    rules = len(asset.config["ingress"]) + len(asset.config["egress"])
    return (
        failed(f"the default group has {rules} rule(s)")
        if rules
        else passed("the default group has no rules")
    )


@check(
    "vpc-nacl-admin-ports", "Network ACLs do not allow administration ports from everyone", "aws.ec2.network_acl", "low",
    reads=["entries"], cis="5.1", rationale="A network ACL is the second barrier when a security group is opened by mistake.",
    remediation="Deny ports 22 and 3389 from 0.0.0.0/0 ahead of the general allow rule.",
    reference=VPC_GUIDE + "vpc-network-acls.html",
)  # fmt: skip
def nacl_admin(asset: Asset, ctx: CheckContext) -> Verdict:
    allowed: list[str] = []
    entries = sorted((e for e in asset.config["entries"] if not e["egress"]), key=lambda e: int(e["rule"]))
    for port, name in ((22, "SSH"), (3389, "RDP")):
        for entry in entries:
            if entry.get("cidr") == "0.0.0.0/0" and _covers(entry, port):
                if entry["action"] == "allow":
                    allowed.append(f"{name} ({port})")
                break
    return (
        failed(f"allowed from everyone: {', '.join(allowed)}")
        if allowed
        else passed("not allowed from everyone")
    )


def _covers(entry: dict[str, Any], port: int) -> bool:
    if str(entry["protocol"]) == "-1":
        return True
    return str(entry["protocol"]) in ("6", "tcp") and entry["from_port"] <= port <= entry["to_port"]


@check(
    "ec2-volume-encryption", "EBS volumes are encrypted", "aws.ec2.volume", "medium", reads=["encrypted"],
    rationale="Snapshots of unencrypted volumes can be copied and read by anyone who gains access to them.",
    remediation="Copy the volume through an encrypted snapshot.", reference=EC2_GUIDE + "ebs-encryption.html",
)  # fmt: skip
def volume_encryption(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("encrypted") if asset.config["encrypted"] else failed("the volume is not encrypted")


@check(
    "ec2-ebs-default-encryption", "New EBS volumes are encrypted by default", "aws.ec2.region_settings", "low",
    reads=["ebs_encryption_by_default"], cis="2.2.1", rationale="The regional default prevents unencrypted volumes from appearing.",
    remediation="Enable EBS encryption by default in every region.", reference=EC2_GUIDE + "encryption-by-default.html",
    cli="aws ec2 enable-ebs-encryption-by-default --region <region>",
    terraform='resource "aws_ebs_encryption_by_default" "this" {\n  enabled = true\n}',
)  # fmt: skip
def ebs_default(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("enabled") if asset.config["ebs_encryption_by_default"] else failed("off in this region")


@check(
    "ec2-public-snapshot", "EBS snapshots are not public", "aws.ec2.snapshot", "critical", reads=["public"],
    rationale="Anyone with an AWS account can copy a public snapshot and read the disk.",
    remediation="Remove the public create-volume permission and block public snapshot sharing.",
    reference=EC2_GUIDE + "block-public-access-snapshots.html",
    cli="aws ec2 modify-snapshot-attribute --snapshot-id <snapshot> --attribute createVolumePermission "
    "--operation-type remove --group-names all",
)  # fmt: skip
def public_snapshot(asset: Asset, ctx: CheckContext) -> Verdict:
    return (
        failed("anyone can copy this snapshot") if asset.config["public"] else passed("not shared publicly")
    )


@check(
    "vpc-flow-logs", "VPCs record flow logs", "aws.ec2.vpc", "medium", reads=["flow_logs"], cis="3.7",
    rationale="Flow logs are often the only record of who connected to what.", remediation="Create a flow log for the VPC.",
    reference=VPC_GUIDE + "flow-logs.html",
)  # fmt: skip
def flow_logs(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("flow logs are on") if asset.config["flow_logs"] else failed("no active flow log")


@check(
    "elb-https", "Public load balancers use HTTPS", "aws.elbv2.load_balancer", "medium", reads=["listeners", "scheme"],
    rationale="Plain HTTP exposes credentials and session cookies on the way.",
    remediation="Add an HTTPS listener and redirect HTTP to it.",
    reference="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/create-https-listener.html",
)  # fmt: skip
def elb_https(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.config["scheme"] != "internet-facing" or asset.get("lb_type") != "application":
        return None
    plain = [
        li["port"]
        for li in asset.config["listeners"]
        if li["protocol"] == "HTTP" and not li.get("redirect_https")
    ]
    return (
        failed(f"plain HTTP on port {format_ports((p, p) for p in plain)}") if plain else passed("HTTPS only")
    )


@check(
    "elb-tls-policy", "Load balancers refuse TLS 1.0 and 1.1", "aws.elbv2.load_balancer", "medium", reads=["listeners"],
    rationale="Older protocol versions have known weaknesses.", remediation="Use a policy named TLS13-1-2 or TLS-1-2.",
    reference="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html",
)  # fmt: skip
def elb_tls(asset: Asset, ctx: CheckContext) -> Verdict | None:
    policies = [li["ssl_policy"] for li in asset.config["listeners"] if li.get("ssl_policy")]
    if not policies:
        return None
    # AWS policy names state the lowest version: ...-TLS13-1-2-..., ...-TLS-1-2-..., ...-FS-1-2-...
    weak = [p for p in policies if not any(m in p for m in ("TLS13-1-2", "TLS13-1-3", "TLS-1-2", "FS-1-2"))]
    return (
        failed("accepts TLS versions older than 1.2", policies=weak) if weak else passed("TLS 1.2 or newer")
    )


@check(
    "elb-access-logs", "Public load balancers write access logs", "aws.elbv2.load_balancer", "low", reads=["access_logs", "scheme"],
    rationale="Access logs show requests that never reach application logs.", remediation="Enable access logs to an S3 bucket.",
    reference="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html",
)  # fmt: skip
def elb_logs(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.config["scheme"] != "internet-facing":
        return None
    return passed("access logs are on") if asset.config["access_logs"] else failed("access logs are off")


@check(
    "lambda-public-url", "Function URLs require authentication", "aws.lambda.function", "medium", reads=["function_url", "policy"],
    rationale="Anyone who knows the URL can run the function with its role.",
    remediation="Set the auth type to AWS_IAM, or put the function behind an authenticated API.",
    reference=LAMBDA_GUIDE + "urls-auth.html",
    cli="aws lambda update-function-url-config --function-name <function> --auth-type AWS_IAM",
)  # fmt: skip
def lambda_url(asset: Asset, ctx: CheckContext) -> Verdict | None:
    url = asset.config["function_url"]
    if not url:
        return None
    if url["auth_type"] != "NONE":
        return passed(f"auth type is {url['auth_type']}")
    context = {"lambda:FunctionUrlAuthType": "NONE"}
    decision = ctx.auth.check(ctx.auth.anonymous, "lambda:InvokeFunctionUrl", asset.id, asset, context)
    if decision.allowed is Tri.TRUE:
        return failed("anyone can call the function URL", decision=decision.to_dict())
    if decision.allowed is Tri.UNKNOWN:
        return unknown("public use depends on conditions", requirements=list(decision.requirements))
    return passed("auth type is NONE but the function policy does not admit the public")


@check(
    "lambda-public-policy", "Function policies do not admit every AWS account", "aws.lambda.function", "high", reads=["policy"],
    rationale="Any AWS account could invoke the function directly.", remediation="Add a source account or source ARN condition.",
    reference=LAMBDA_GUIDE + "access-control-resource-based.html",
)  # fmt: skip
def lambda_policy(asset: Asset, ctx: CheckContext) -> Verdict:
    outsider = ctx.auth.external("arn:aws:iam::000000000000:role/anyone", "000000000000")
    decision = ctx.auth.check(
        outsider, "lambda:InvokeFunction", asset.id, asset, {"lambda:InvokedViaFunctionUrl": "false"}
    )
    if decision.allowed is Tri.TRUE:
        return failed("any AWS account can invoke the function", decision=decision.to_dict())
    if decision.allowed is Tri.UNKNOWN:
        return unknown("outside use depends on conditions", requirements=list(decision.requirements))
    return passed("no public invoke permission")


@check(
    "lambda-runtime", "Functions use supported runtimes", "aws.lambda.function", "medium", reads=["runtime"],
    rationale="Deprecated runtimes receive no security patches.", remediation="Move the function to a supported runtime.",
    reference=LAMBDA_GUIDE + "lambda-runtimes.html",
)  # fmt: skip
def lambda_runtime(asset: Asset, ctx: CheckContext) -> Verdict | None:
    runtime = asset.config["runtime"]
    if not runtime:  # container images have no managed runtime
        return None
    if runtime in DEPRECATED_RUNTIMES:
        return failed(f"runtime {runtime} is deprecated", runtime=runtime)
    if runtime in SUPPORTED_RUNTIMES:
        return passed(f"runtime {runtime} is supported", runtime=runtime)
    return unknown(f"runtime {runtime} is newer than the list this check knows", runtime=runtime)


@check(
    "lambda-secret-env", "Functions do not hold secrets in environment variables", "aws.lambda.function", "medium", reads=["env_names"],
    rationale="Environment variables are visible to everyone who may read the function's configuration.",
    remediation="Store the value in Secrets Manager and read it at run time.",
    reference=LAMBDA_GUIDE + "configuration-envvars.html",
)  # fmt: skip
def lambda_env(asset: Asset, ctx: CheckContext) -> Verdict:
    names = [n for n in asset.config["env_names"] if SECRET_NAME.search(n)]
    if names:
        return failed(
            f"variables named like secrets: {', '.join(names)}",
            names=names,
            judged_by="name only; values are not collected",
        )
    return passed("no variable is named like a secret")
