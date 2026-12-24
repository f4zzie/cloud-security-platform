"""Constructors for the fixes attached to edges, with display-only CLI and Terraform text."""

from __future__ import annotations

import json
from typing import Any

from analyzers.model import Asset
from attack_paths.graph import Fix


def _short(arn: str) -> str:
    return arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1]


def restrict_ingress(group: Asset, rule: dict[str, Any]) -> Fix:
    low, high = rule["ports"]
    peer = rule["peer"]
    ports = f"{low}" if low == high else f"{low}-{high}"
    group_id = _short(group.id)
    every_port = (low, high) == (0, 65535)
    permission: dict[str, Any] = {"IpProtocol": "-1"} if every_port else {
        "IpProtocol": "tcp", "FromPort": low, "ToPort": high
    }  # fmt: skip
    if peer.startswith("sg-"):
        permission["UserIdGroupPairs"] = [{"GroupId": peer}]
    elif ":" in peer:
        permission["Ipv6Ranges"] = [{"CidrIpv6": peer}]
    else:
        permission["IpRanges"] = [{"CidrIp": peer}]
    return Fix(
        kind="remove_ingress",
        target=group.id,
        params={"peer": peer, "ports": [low, high]},
        title=f"Remove {peer} from port {'any' if every_port else ports} of security group {group.name}",
        impact=f"Clients that legitimately connect from {peer} lose access; allow their addresses explicitly.",
        cli=f"aws ec2 revoke-security-group-ingress --group-id {group_id} "
        f"--ip-permissions '{json.dumps([permission])}'",
        terraform=(
            f'# Remove the ingress rule for {peer} from aws_security_group "{group.name}", or narrow it:\n'
            'resource "aws_vpc_security_group_ingress_rule" "restricted" {\n'
            f'  security_group_id = "{group_id}"\n  cidr_ipv4         = "<trusted CIDR>"\n'
            f'  ip_protocol       = "tcp"\n  from_port         = {low}\n  to_port           = {high}\n}}'
        ),
    )


def deny_actions(principal: Asset, actions: list[str], resource: str) -> Fix:
    kind = "user" if principal.type == "aws.iam.user" else "role"
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": actions, "Resource": resource}],
    }
    text = json.dumps(document)
    # The same text as json.dumps(document, indent=2), which is slow and called for every edge.
    listed = ",\n".join(f"        {json.dumps(a)}" for a in actions)
    indented = (
        '{\n  "Version": "2012-10-17",\n  "Statement": [\n    {\n      "Effect": "Deny",\n'
        f'      "Action": [\n{listed}\n      ],\n      "Resource": {json.dumps(resource)}\n    }}\n  ]\n}}'
    )
    return Fix(
        kind="deny_actions",
        target=principal.id,
        params={"actions": actions, "resource": resource},
        title=f"Remove {', '.join(actions)} on {resource} from {kind} {principal.name}",
        impact=f"{principal.name} can no longer perform {', '.join(actions)} on {resource}. "
        "Prefer removing the allow; an explicit deny has the same effect.",
        cli=f"aws iam put-{kind}-policy --{kind}-name {principal.name} --policy-name deny-attack-path-step "
        f"--policy-document '{text}'",
        terraform=(
            f'resource "aws_iam_{kind}_policy" "deny_attack_path_step" {{\n  name = "deny-attack-path-step"\n'
            f'  {kind} = "{principal.name}"\n  policy = jsonencode({indented})\n}}'
        ),
    )


def detach_policies(principal: Asset, policies: list[str]) -> Fix:
    kind = "user" if principal.type == "aws.iam.user" else "role"
    commands = [
        f"aws iam detach-{kind}-policy --{kind}-name {principal.name} --policy-arn {p}"
        if p.startswith("arn:")
        else f"aws iam delete-{kind}-policy --{kind}-name {principal.name} --policy-name {p}"
        for p in policies
    ]
    return Fix(
        kind="detach_policies",
        target=principal.id,
        params={"policies": policies},
        title=f"Replace administrator access of {kind} {principal.name} with the permissions it uses",
        impact=f"Everything {principal.name} does through {', '.join(_short(p) for p in policies)} stops "
        "until a narrower policy is attached.",
        cli="\n".join(commands),
        terraform=f'# Remove the attachment of {", ".join(policies)} from aws_iam_{kind} "{principal.name}"',
    )


def remove_trust(role: Asset, statement: int, principal: str) -> Fix:
    return Fix(
        kind="remove_trust",
        target=role.id,
        params={"statement": statement, "principal": principal},
        title=f"Remove {principal} from the trust policy of role {role.name}",
        impact=f"{principal} can no longer assume {role.name}.",
        cli=f"aws iam update-assume-role-policy --role-name {role.name} --policy-document file://trust.json",
        terraform=f'# Remove "{principal}" from assume_role_policy of aws_iam_role "{role.name}"',
    )


def restrict_trust(role: Asset, statement: int, operator: str, key: str, value: str, title: str) -> Fix:
    return Fix(
        kind="restrict_trust",
        target=role.id,
        params={"statement": statement, "operator": operator, "key": key, "value": value},
        title=title,
        impact=f"Only callers that satisfy {key} can assume {role.name}.",
        cli=f"aws iam update-assume-role-policy --role-name {role.name} --policy-document file://trust.json",
        terraform=(
            f'# In assume_role_policy of aws_iam_role "{role.name}", statement {statement + 1}:\n'
            f'condition {{\n  test     = "{operator}"\n  variable = "{key}"\n  values   = ["{value}"]\n}}'
        ),
    )


def remove_policy_statement(resource: Asset, statement: int, label: str) -> Fix:
    kind = resource.type.split(".")[1]
    return Fix(
        kind="remove_policy_statement",
        target=resource.id,
        params={"statement": statement},
        title=f"Remove {label} from the resource policy of {resource.name}",
        impact="Callers that rely on this statement lose access.",
        cli={
            "s3": f"aws s3api put-bucket-policy --bucket {resource.name} --policy file://policy.json",
            "secretsmanager": f"aws secretsmanager put-resource-policy --secret-id {resource.id} "
            "--resource-policy file://policy.json",
            "lambda": f"aws lambda remove-permission --function-name {resource.name} --statement-id {label}",
        }.get(kind, "# Edit the resource policy"),
        terraform=f'# Remove statement "{label}" from the policy resource of {resource.name}',
    )


def block_public_access(bucket: Asset) -> Fix:
    return Fix(
        kind="block_public_access",
        target=bucket.id,
        params={},
        title=f"Turn on S3 Block Public Access for {bucket.name}",
        impact="Anonymous and public cross-account readers lose access; serve public content through CloudFront.",
        cli=f"aws s3api put-public-access-block --bucket {bucket.name} --public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        terraform=(
            'resource "aws_s3_bucket_public_access_block" "this" {\n'
            f'  bucket                  = "{bucket.name}"\n  block_public_acls       = true\n'
            "  ignore_public_acls      = true\n  block_public_policy     = true\n"
            "  restrict_public_buckets = true\n}"
        ),
    )


def require_function_auth(function: Asset) -> Fix:
    return Fix(
        kind="require_function_auth",
        target=function.id,
        params={},
        title=f"Require IAM authentication on the URL of function {function.name}",
        impact="Callers must sign requests with AWS credentials that are allowed to invoke the function.",
        cli=f"aws lambda update-function-url-config --function-name {function.name} --auth-type AWS_IAM",
        terraform=(
            'resource "aws_lambda_function_url" "this" {\n'
            f'  function_name      = "{function.name}"\n  authorization_type = "AWS_IAM"\n}}'
        ),
    )


def detach_role(compute: Asset, role_arn: str) -> Fix:
    if compute.type == "aws.ec2.instance":
        cli = (
            f"aws ec2 describe-iam-instance-profile-associations --filters Name=instance-id,Values={_short(compute.id)}\n"
            "aws ec2 disassociate-iam-instance-profile --association-id <association id>"
        )
        terraform = f'# Remove iam_instance_profile from aws_instance "{compute.name}" or use a narrower role'
    else:
        cli = f"aws lambda update-function-configuration --function-name {compute.name} --role <narrower role ARN>"
        terraform = f'# Set role of aws_lambda_function "{compute.name}" to a narrower role'
    return Fix(
        kind="detach_role",
        target=compute.id,
        params={"role": role_arn},
        title=f"Give {'instance' if compute.type == 'aws.ec2.instance' else 'function'} {compute.name} a narrower role",
        impact=f"{compute.name} loses every permission of role {_short(role_arn)} that the new role does not have.",
        cli=cli,
        terraform=terraform,
    )
