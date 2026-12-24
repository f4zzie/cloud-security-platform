"""Network, compute and load balancers of one region."""

from __future__ import annotations

from typing import Any

from collectors.aws.reader import Reader

_ROUTE_TARGETS = (
    "GatewayId", "NatGatewayId", "TransitGatewayId", "VpcPeeringConnectionId", "EgressOnlyInternetGatewayId",
    "LocalGatewayId", "CarrierGatewayId", "NetworkInterfaceId", "InstanceId", "CoreNetworkArn",
)  # fmt: skip


def _name(item: dict[str, Any], fallback: str) -> str:
    return next((t["Value"] for t in item.get("Tags") or [] if t["Key"] == "Name" and t["Value"]), fallback)


def _rules(permissions: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return [
        {
            "protocol": p["IpProtocol"],
            "from_port": p.get("FromPort"),
            "to_port": p.get("ToPort"),
            "cidrs": [r["CidrIp"] for r in p.get("IpRanges") or []],
            "ipv6_cidrs": [r["CidrIpv6"] for r in p.get("Ipv6Ranges") or []],
            "sg_refs": [g["GroupId"] for g in p.get("UserIdGroupPairs") or [] if g.get("GroupId")],
            "prefix_lists": [x["PrefixListId"] for x in p.get("PrefixListIds") or []],
        }
        for p in permissions or []
    ]


def collect_network(reader: Reader, region: str) -> None:
    def listing(method: str, key: str, asset_type: str, **params: Any) -> list[dict[str, Any]]:
        return reader.listing("ec2", method, key, region, types=[asset_type], **params)

    def add(asset_type: str, kind: str, item: dict[str, Any], identifier: str, **config: Any) -> Any:
        arn = reader.arn("ec2", region, f"{kind}/{identifier}")
        return reader.add(
            asset_type, arn, region, name=_name(item, identifier), tags=item.get("Tags"), **config
        )

    vpcs = [
        add("aws.ec2.vpc", "vpc", v, v["VpcId"], cidr=v["CidrBlock"], is_default=bool(v.get("IsDefault")))
        for v in listing("describe_vpcs", "Vpcs", "aws.ec2.vpc")
    ]
    logs = reader.listing("ec2", "describe_flow_logs", "FlowLogs", region, types=[])
    if reason := reader.failed("DescribeFlowLogs", region):
        reader.mark_unknown(vpcs, "flow_logs", reason)
    else:
        logged = {f["ResourceId"] for f in logs if f.get("FlowLogStatus") == "ACTIVE"}
        for vpc in vpcs:
            vpc.config["flow_logs"] = vpc.id.rsplit("/", 1)[-1] in logged
    for item in listing("describe_subnets", "Subnets", "aws.ec2.subnet"):
        add("aws.ec2.subnet", "subnet", item, item["SubnetId"], vpc_id=item["VpcId"], cidr=item["CidrBlock"],
            map_public_ip=bool(item.get("MapPublicIpOnLaunch")))  # fmt: skip
    for item in listing("describe_internet_gateways", "InternetGateways", "aws.ec2.internet_gateway"):
        add("aws.ec2.internet_gateway", "internet-gateway", item, item["InternetGatewayId"],
            vpc_ids=[a["VpcId"] for a in item.get("Attachments") or [] if a.get("VpcId")])  # fmt: skip
    for item in listing("describe_route_tables", "RouteTables", "aws.ec2.route_table"):
        associations = item.get("Associations") or []
        add("aws.ec2.route_table", "route-table", item, item["RouteTableId"], vpc_id=item["VpcId"],
            main=any(a.get("Main") for a in associations),
            subnet_ids=[a["SubnetId"] for a in associations if a.get("SubnetId")],
            routes=[_route(r) for r in item.get("Routes") or []])  # fmt: skip
    for item in listing("describe_network_acls", "NetworkAcls", "aws.ec2.network_acl"):
        add("aws.ec2.network_acl", "network-acl", item, item["NetworkAclId"], vpc_id=item["VpcId"],
            is_default=bool(item.get("IsDefault")),
            subnet_ids=[a["SubnetId"] for a in item.get("Associations") or []],
            entries=[_acl_entry(e) for e in item.get("Entries") or []])  # fmt: skip
    for item in listing("describe_security_groups", "SecurityGroups", "aws.ec2.security_group"):
        arn = reader.arn("ec2", region, f"security-group/{item['GroupId']}")
        # The group's own name matters: "default" has a check of its own.
        reader.add("aws.ec2.security_group", arn, region, name=item["GroupName"], tags=item.get("Tags"),
                   vpc_id=item.get("VpcId"), ingress=_rules(item.get("IpPermissions")),
                   egress=_rules(item.get("IpPermissionsEgress")))  # fmt: skip


def _route(route: dict[str, Any]) -> dict[str, Any]:
    destination = (
        route.get("DestinationCidrBlock")
        or route.get("DestinationIpv6CidrBlock")
        or route.get("DestinationPrefixListId")
    )
    target = next((route[k] for k in _ROUTE_TARGETS if route.get(k)), None)
    return {"destination": destination, "target": target, "state": route.get("State", "active")}


def _acl_entry(entry: dict[str, Any]) -> dict[str, Any]:
    ports = entry.get("PortRange") or {}
    return {
        "rule": entry["RuleNumber"],
        "egress": bool(entry["Egress"]),
        "protocol": str(entry["Protocol"]),
        "action": entry["RuleAction"],
        "cidr": entry.get("CidrBlock"),
        "ipv6_cidr": entry.get("Ipv6CidrBlock"),
        "from_port": ports.get("From"),
        "to_port": ports.get("To"),
    }


def collect_compute(reader: Reader, region: str) -> None:
    instances = []
    for reservation in reader.listing(
        "ec2", "describe_instances", "Reservations", region, types=["aws.ec2.instance"]
    ):
        for item in reservation["Instances"]:
            if item["State"]["Name"] != "terminated":
                instances.append(_instance(reader, region, item))
    managed = reader.listing(
        "ssm", "describe_instance_information", "InstanceInformationList", region, types=[]
    )
    if reason := reader.failed("DescribeInstanceInformation", region):
        reader.mark_unknown(instances, "ssm_managed", reason)
    else:
        online = {m["InstanceId"] for m in managed if m.get("PingStatus") == "Online"}
        for instance in instances:
            instance.config["ssm_managed"] = instance.id.rsplit("/", 1)[-1] in online

    for item in reader.listing("ec2", "describe_volumes", "Volumes", region, types=["aws.ec2.volume"]):
        reader.add("aws.ec2.volume", reader.arn("ec2", region, f"volume/{item['VolumeId']}"), region,
                   name=_name(item, item["VolumeId"]), tags=item.get("Tags"), encrypted=bool(item["Encrypted"]),
                   instance_ids=[a["InstanceId"] for a in item.get("Attachments") or [] if a.get("InstanceId")])  # fmt: skip
    snapshots = [
        reader.add("aws.ec2.snapshot", reader.arn("ec2", region, f"snapshot/{s['SnapshotId']}"), region,
                   name=_name(s, s["SnapshotId"]), tags=s.get("Tags"), encrypted=bool(s.get("Encrypted")))
        for s in reader.listing("ec2", "describe_snapshots", "Snapshots", region, types=["aws.ec2.snapshot"], OwnerIds=["self"])
    ]  # fmt: skip
    if snapshots:
        before = len(reader.snapshot.gaps)
        shared = reader.listing("ec2", "describe_snapshots", "Snapshots", region, types=[], OwnerIds=["self"],
                                RestorableByUserIds=["all"])  # fmt: skip
        if len(reader.snapshot.gaps) > before:
            reader.mark_unknown(
                snapshots, "public", f"sharing could not be read ({reader.snapshot.gaps[-1].code})"
            )
        else:
            public = {s["SnapshotId"] for s in shared}
            for snapshot in snapshots:
                snapshot.config["public"] = snapshot.id.rsplit("/", 1)[-1] in public
    settings = reader.add("aws.ec2.region_settings", reader.arn("ec2", region, "region-settings"), region,
                          name=f"EC2 settings in {region}")  # fmt: skip
    reader.field(settings, "ebs_encryption_by_default", "ec2", "get_ebs_encryption_by_default", region,
                 value=lambda r: bool(r["EbsEncryptionByDefault"]))  # fmt: skip


def _instance(reader: Reader, region: str, item: dict[str, Any]) -> Any:
    options = item.get("MetadataOptions") or {}
    interfaces = [
        {
            "id": nic["NetworkInterfaceId"],
            "subnet_id": nic.get("SubnetId"),
            "private_ip": nic.get("PrivateIpAddress"),
            "public_ip": (nic.get("Association") or {}).get("PublicIp"),
            "ipv6": next((a["Ipv6Address"] for a in nic.get("Ipv6Addresses") or []), None),
            "security_groups": [g["GroupId"] for g in nic.get("Groups") or []],
        }
        for nic in item.get("NetworkInterfaces") or []
    ]
    identifier = item["InstanceId"]
    asset = reader.add(
        "aws.ec2.instance", reader.arn("ec2", region, f"instance/{identifier}"), region, name=_name(item, identifier),
        tags=item.get("Tags"), state=item["State"]["Name"], network_interfaces=interfaces,
        instance_profile_arn=(item.get("IamInstanceProfile") or {}).get("Arn"),
    )  # fmt: skip
    if options:
        asset.config["imds"] = {
            "http_tokens": options.get("HttpTokens"),
            "http_endpoint": options.get("HttpEndpoint"),
            "hop_limit": options.get("HttpPutResponseHopLimit"),
        }
    else:
        asset.unknown["imds"] = "metadata options were not returned"
    return asset


def collect_load_balancers(reader: Reader, region: str) -> None:
    kind = "aws.elbv2.load_balancer"
    balancers = {
        item["LoadBalancerArn"]: reader.add(
            kind, item["LoadBalancerArn"], region, name=item["LoadBalancerName"], scheme=item.get("Scheme"),
            lb_type=item.get("Type"), security_groups=item.get("SecurityGroups") or [],
            subnet_ids=[z["SubnetId"] for z in item.get("AvailabilityZones") or [] if z.get("SubnetId")],
        )
        for item in reader.listing("elbv2", "describe_load_balancers", "LoadBalancers", region, types=[kind])
    }  # fmt: skip
    if not balancers:
        return
    for arn, asset in balancers.items():
        reader.field(asset, "listeners", "elbv2", "describe_listeners", region, LoadBalancerArn=arn,
                     value=lambda r: [_listener(x) for x in r["Listeners"]])  # fmt: skip
        reader.field(asset, "access_logs", "elbv2", "describe_load_balancer_attributes", region, LoadBalancerArn=arn,
                     value=lambda r: any(a["Key"] == "access_logs.s3.enabled" and a["Value"] == "true"
                                         for a in r["Attributes"]))  # fmt: skip
    groups = reader.listing("elbv2", "describe_target_groups", "TargetGroups", region, types=[])
    if reason := reader.failed("DescribeTargetGroups", region):
        reader.mark_unknown(balancers.values(), "targets", reason)
        return
    for asset in balancers.values():
        asset.config["targets"] = []
    for group in groups:
        for arn in group.get("LoadBalancerArns") or []:
            if arn not in balancers:
                continue
            asset, known = balancers[arn], list(balancers[arn].get("targets", []))
            kind_of_target = group.get("TargetType", "instance")

            def targets(response: dict[str, Any], kind: str = kind_of_target) -> list[dict[str, Any]]:
                return [
                    {"type": kind, "id": t["Target"]["Id"], "port": t["Target"].get("Port")}
                    for t in response["TargetHealthDescriptions"]
                ]

            found = reader.field(asset, "targets", "elbv2", "describe_target_health", region,
                                 TargetGroupArn=group["TargetGroupArn"], value=targets)  # fmt: skip
            if found is None:
                asset.config.pop("targets", None)
            else:
                asset.config["targets"] = [*known, *found]


def _listener(item: dict[str, Any]) -> dict[str, Any]:
    redirects = [
        (a.get("RedirectConfig") or {}).get("Protocol") for a in item.get("DefaultActions") or [] if a["Type"] == "redirect"
    ]  # fmt: skip
    return {
        "port": item.get("Port"),
        "protocol": item.get("Protocol"),
        "ssl_policy": item.get("SslPolicy"),
        "redirect_https": "HTTPS" in redirects,
    }
