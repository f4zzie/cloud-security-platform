"""Catalogue of documented AWS privilege-escalation combinations.

Each technique lists the permissions it needs and what else must be true. The catalogue is
used to assess configuration; the entries describe permissions, not commands to run.

Sources: AWS IAM User Guide (PassRole, permissions boundaries), Rhino Security Labs,
"AWS IAM Privilege Escalation - Methods and Mitigation", and the pathfinding.cloud and
hackingthe.cloud catalogues.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

_IAM = "https://docs.aws.amazon.com/IAM/latest/UserGuide/"
_RHINO = "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
_PASSROLE = _IAM + "id_roles_use_passrole.html"

Kind = Literal["self", "group", "policy", "user", "role", "assumable_role", "pass_role", "compute"]


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    kind: Kind
    permissions: tuple[str, ...]
    prerequisites: str
    reference: str = _RHINO
    service: str = ""  # service principal the passed role must trust


TECHNIQUES: tuple[Technique, ...] = (
    # Change one's own permissions
    Technique("iam-put-user-policy", "Add an inline policy to oneself", "self", ("iam:PutUserPolicy",), "The caller is an IAM user."),
    Technique("iam-attach-user-policy", "Attach a managed policy to oneself", "self", ("iam:AttachUserPolicy",), "The caller is an IAM user."),
    Technique("iam-put-role-policy", "Add an inline policy to one's own role", "self", ("iam:PutRolePolicy",), "The caller is a role session."),
    Technique("iam-attach-role-policy", "Attach a managed policy to one's own role", "self", ("iam:AttachRolePolicy",), "The caller is a role session."),
    Technique("iam-put-group-policy", "Add an inline policy to a group one belongs to", "group", ("iam:PutGroupPolicy",), "The caller is a member of the group."),
    Technique("iam-attach-group-policy", "Attach a managed policy to a group one belongs to", "group", ("iam:AttachGroupPolicy",), "The caller is a member of the group."),
    Technique("iam-add-user-to-group", "Join a group with administrator access", "group", ("iam:AddUserToGroup",), "A group with administrator access exists."),
    Technique("iam-create-policy-version", "Publish a new default version of an attached policy", "policy", ("iam:CreatePolicyVersion",), "A customer managed policy is attached to the caller."),
    Technique("iam-set-default-policy-version", "Reactivate another version of an attached policy", "policy", ("iam:SetDefaultPolicyVersion",), "The attached customer managed policy has other versions."),
    # Become another identity
    Technique("iam-create-access-key", "Create an access key for another user", "user", ("iam:CreateAccessKey",), "The user has fewer than two access keys."),
    Technique("iam-create-login-profile", "Set a console password for a user without one", "user", ("iam:CreateLoginProfile",), "The user has no console password."),
    Technique("iam-update-login-profile", "Change another user's console password", "user", ("iam:UpdateLoginProfile",), "The user has a console password; MFA, if enabled, still applies."),
    Technique("iam-update-assume-role-policy", "Rewrite a role's trust policy", "role", ("iam:UpdateAssumeRolePolicy",), "The role is in the caller's account."),
    Technique("iam-modify-assumable-role", "Add permissions to a role one can assume", "assumable_role", ("sts:AssumeRole", "iam:AttachRolePolicy or iam:PutRolePolicy"), "The caller can already assume the role."),
    # Pass a role to a service that runs the caller's code
    Technique("passrole-ec2", "Launch an instance with a privileged role", "pass_role", ("iam:PassRole", "ec2:RunInstances"), "The role has an instance profile and trusts EC2.", _PASSROLE, "ec2.amazonaws.com"),
    Technique("passrole-lambda-invoke", "Create and invoke a function with a privileged role", "pass_role", ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"), "The role trusts Lambda.", _PASSROLE, "lambda.amazonaws.com"),
    Technique("passrole-lambda-permission", "Create a function with a privileged role and let another account invoke it", "pass_role", ("iam:PassRole", "lambda:CreateFunction", "lambda:AddPermission"), "The role trusts Lambda.", _PASSROLE, "lambda.amazonaws.com"),
    Technique("passrole-lambda-event", "Create a function with a privileged role and connect an event source", "pass_role", ("iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"), "The role trusts Lambda and can read the event source.", _PASSROLE, "lambda.amazonaws.com"),
    Technique("passrole-ecs", "Run a container task with a privileged role", "pass_role", ("iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"), "The role trusts ECS tasks and a cluster exists.", _PASSROLE, "ecs-tasks.amazonaws.com"),
    Technique("passrole-glue-job", "Create and start a Glue job with a privileged role", "pass_role", ("iam:PassRole", "glue:CreateJob", "glue:StartJobRun"), "The role trusts Glue.", _PASSROLE, "glue.amazonaws.com"),
    Technique("passrole-cloudformation", "Create a stack that acts with a privileged role", "pass_role", ("iam:PassRole", "cloudformation:CreateStack"), "The role trusts CloudFormation.", _PASSROLE, "cloudformation.amazonaws.com"),
    Technique("passrole-codebuild", "Create and start a build project with a privileged role", "pass_role", ("iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"), "The role trusts CodeBuild.", _PASSROLE, "codebuild.amazonaws.com"),
    Technique("passrole-sagemaker", "Create and open a notebook with a privileged role", "pass_role", ("iam:PassRole", "sagemaker:CreateNotebookInstance", "sagemaker:CreatePresignedNotebookInstanceUrl"), "The role trusts SageMaker.", _PASSROLE, "sagemaker.amazonaws.com"),
    Technique("passrole-states", "Create and start a state machine with a privileged role", "pass_role", ("iam:PassRole", "states:CreateStateMachine", "states:StartExecution"), "The role trusts Step Functions.", _PASSROLE, "states.amazonaws.com"),
    # Take over a workload and thereby its role
    Technique("ssm-send-command", "Run commands on an instance through Systems Manager", "compute", ("ssm:SendCommand",), "The instance is managed by Systems Manager.", "https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command.html"),
    Technique("ssm-start-session", "Open a session on an instance through Systems Manager", "compute", ("ssm:StartSession",), "The instance is managed by Systems Manager.", "https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html"),
    Technique("ec2-user-data", "Replace an instance's user data and restart it", "compute", ("ec2:ModifyInstanceAttribute", "ec2:StopInstances", "ec2:StartInstances"), "The instance runs its user data at boot.", "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html"),
    Technique("lambda-update-code", "Replace the code of a function", "compute", ("lambda:UpdateFunctionCode",), "The function is invoked afterwards, by the caller or by its normal trigger."),
    Technique("lambda-update-configuration", "Load a layer into a function", "compute", ("lambda:UpdateFunctionConfiguration",), "The function is invoked afterwards, by the caller or by its normal trigger."),
)  # fmt: skip

BY_ID = {t.id: t for t in TECHNIQUES}
