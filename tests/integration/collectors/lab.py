"""The simulated account that the collector tests read."""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError

from analyzers.model import Snapshot
from collectors.authoring import allow, policy, trust
from collectors.aws.collector import AwsCollector
from collectors.aws.session import AwsTarget

A = "123456789012"
REGION = "us-east-1"
SECRET_VALUE = "hunter2-must-never-appear"
TARGET = AwsTarget(regions=(REGION,), name="lab", tags={"environment": "production"})


def collect(*targets: AwsTarget, **options: Any) -> Snapshot:
    return AwsCollector(targets or (TARGET,), **options).collect()


def populate(managed_policies: bool = True) -> dict[str, str]:
    """A small account with one deliberate path: internet -> instance -> role -> bucket."""
    ec2, iam, s3 = boto3.client("ec2"), boto3.client("iam"), boto3.client("s3")
    vpc = ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.9.1.0/24")["Subnet"]["SubnetId"]
    subnet_b = ec2.create_subnet(VpcId=vpc, CidrBlock="10.9.2.0/24", AvailabilityZone="us-east-1b")["Subnet"][
        "SubnetId"
    ]
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    group = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": group}]},
        ],
    )

    iam.create_role(
        RoleName="web",
        AssumeRolePolicyDocument=json.dumps(trust({"Service": "ec2.amazonaws.com"})),
        Tags=[{"Key": "team", "Value": "web"}],
    )
    grant = policy(allow(["s3:GetObject", "kms:Decrypt"]))
    iam.put_role_policy(RoleName="web", PolicyName="read", PolicyDocument=json.dumps(grant))
    iam.create_instance_profile(InstanceProfileName="web")
    iam.add_role_to_instance_profile(InstanceProfileName="web", RoleName="web")
    iam.create_group(GroupName="ops")
    if managed_policies:
        iam.attach_group_policy(GroupName="ops", PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess")
    iam.create_user(UserName="ana", Tags=[{"Key": "team", "Value": "ops"}])
    iam.add_user_to_group(GroupName="ops", UserName="ana")
    access_key = iam.create_access_key(UserName="ana")["AccessKey"]["AccessKeyId"]
    iam.create_login_profile(UserName="ana", Password="Correct-horse-9")
    limit = iam.create_policy(PolicyName="limit", PolicyDocument=json.dumps(policy(allow("s3:*"))))["Policy"][
        "Arn"
    ]
    iam.create_policy_version(
        PolicyArn=limit, PolicyDocument=json.dumps(policy(allow("s3:Get*"))), SetAsDefault=True
    )
    iam.create_user(UserName="ben")
    # moto supports boundaries on roles only.
    iam.create_role(
        RoleName="bounded",
        AssumeRolePolicyDocument=json.dumps(trust({"Service": "ec2.amazonaws.com"})),
        PermissionsBoundary=limit,
    )
    iam.create_open_id_connect_provider(
        Url="https://token.actions.githubusercontent.com",
        ClientIDList=["sts.amazonaws.com"],
        ThumbprintList=["a" * 40],
    )

    instance = ec2.run_instances(
        ImageId="ami-0123456789abcdef0", MinCount=1, MaxCount=1, IamInstanceProfile={"Name": "web"},
        MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": True, "Groups": [group]}],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-1"}]}],
    )["Instances"][0]["InstanceId"]  # fmt: skip

    kms = boto3.client("kms")
    key = kms.create_key()["KeyMetadata"]
    kms.create_alias(AliasName="alias/data", TargetKeyId=key["KeyId"])
    s3.create_bucket(Bucket="lab-data")
    s3.put_bucket_tagging(
        Bucket="lab-data", Tagging={"TagSet": [{"Key": "DataClassification", "Value": "restricted"}]}
    )
    s3.put_bucket_encryption(
        Bucket="lab-data",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": "alias/data",
                    }
                }
            ]
        },
    )
    s3.put_bucket_policy(
        Bucket="lab-data",
        Policy=json.dumps(policy(allow("s3:GetObject", "arn:aws:s3:::lab-data/public/*", Principal="*"))),
    )
    s3.create_bucket(Bucket="lab-closed", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    s3.put_public_access_block(
        Bucket="lab-closed",
        PublicAccessBlockConfiguration=dict.fromkeys(
            ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True
        ),
    )

    boto3.client("secretsmanager").create_secret(Name="db", SecretString=SECRET_VALUE)
    boto3.client("ssm").put_parameter(Name="/app/token", Value=SECRET_VALUE, Type="SecureString")
    role = f"arn:aws:iam::{A}:role/web"
    iam.create_role(
        RoleName="fn", AssumeRolePolicyDocument=json.dumps(trust({"Service": "lambda.amazonaws.com"}))
    )
    for name, service in (("deploy", "cloudformation"), ("build", "codebuild")):
        document = json.dumps(trust({"Service": f"{service}.amazonaws.com"}))
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=document)
    template = {
        "Parameters": {"Password": {"Type": "String"}},
        "Resources": {"Topic": {"Type": "AWS::SNS::Topic"}},
        "Outputs": {"Password": {"Value": {"Ref": "Password"}}},
    }
    boto3.client("cloudformation").create_stack(
        StackName="app", TemplateBody=json.dumps(template), RoleARN=f"arn:aws:iam::{A}:role/deploy",
        Parameters=[{"ParameterKey": "Password", "ParameterValue": SECRET_VALUE}],
    )  # fmt: skip
    boto3.client("codebuild").create_project(
        name="build", serviceRole=f"arn:aws:iam::{A}:role/build", artifacts={"type": "NO_ARTIFACTS"},
        source={"type": "S3", "location": "lab-data/source.zip"},
        environment={
            "type": "LINUX_CONTAINER", "image": "aws/codebuild/standard:7.0", "computeType": "BUILD_GENERAL1_SMALL",
            "environmentVariables": [{"name": "TOKEN", "value": SECRET_VALUE, "type": "PLAINTEXT"}],
        },
    )  # fmt: skip
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("index.py", "def handler(e, c): return 1")
    functions = boto3.client("lambda")
    functions.create_function(
        FunctionName="fn", Runtime="python3.13", Role=role.replace("/web", "/fn"), Handler="index.handler",
        Code={"ZipFile": archive.getvalue()}, Environment={"Variables": {"DB_PASSWORD": SECRET_VALUE, "STAGE": "x"}},
    )  # fmt: skip
    functions.add_permission(
        FunctionName="fn", StatementId="s", Action="lambda:InvokeFunction", Principal="events.amazonaws.com"
    )
    functions.create_function_url_config(FunctionName="fn", AuthType="NONE")
    boto3.client("rds").create_db_instance(
        DBInstanceIdentifier="orders",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=5,
        MasterUsername="x",
        MasterUserPassword=SECRET_VALUE,
        StorageEncrypted=True,
    )

    elb = boto3.client("elbv2")
    balancer = elb.create_load_balancer(Name="front", Subnets=[subnet, subnet_b], SecurityGroups=[group])[
        "LoadBalancers"
    ][0]["LoadBalancerArn"]
    target_group = elb.create_target_group(Name="web", Protocol="HTTP", Port=8080, VpcId=vpc)["TargetGroups"][
        0
    ]["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=target_group, Targets=[{"Id": instance}])
    elb.create_listener(
        LoadBalancerArn=balancer,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": target_group}],
    )

    s3.create_bucket(Bucket="lab-trail")
    trail = boto3.client("cloudtrail")
    trail.create_trail(Name="main", S3BucketName="lab-trail", IsMultiRegionTrail=True)
    trail.start_logging(Name="main")
    boto3.client("guardduty").create_detector(Enable=True)
    config = boto3.client("config")
    config.put_configuration_recorder(ConfigurationRecorder={"name": "default", "roleARN": role})
    ec2.create_flow_logs(
        ResourceIds=[vpc],
        ResourceType="VPC",
        TrafficType="ALL",
        LogDestinationType="s3",
        LogDestination="arn:aws:s3:::lab-trail",
    )
    volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=True)["VolumeId"]
    shared = ec2.create_snapshot(VolumeId=volume)["SnapshotId"]
    ec2.modify_snapshot_attribute(
        SnapshotId=shared, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
    )
    return {"vpc": vpc, "subnet": subnet, "igw": igw, "group": group, "instance": instance, "key": key["Arn"], "access_key": access_key, "shared": shared, "limit": limit}  # fmt: skip


def refuse(monkeypatch: pytest.MonkeyPatch, *operations: str, code: str = "AccessDenied") -> None:
    """Make AWS refuse the given operations, below the guard and the collector."""
    import botocore.client

    original = botocore.client.BaseClient._make_request

    def patched(self: Any, model: Any, request: Any, context: Any) -> Any:
        if model.name in operations:
            raise ClientError(
                {"Error": {"Code": code, "Message": f"not authorized: {model.name}"}}, model.name
            )
        return original(self, model, request, context)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_request", patched)
