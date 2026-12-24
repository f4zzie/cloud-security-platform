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
_STACK_ROLE = "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-iam-servicerole.html"

Kind = Literal[
    "self", "group", "policy", "user", "role", "assumable_role", "pass_role", "service_resource",
    "compute", "resource_policy",
]  # fmt: skip


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    kind: Kind
    permissions: tuple[str, ...]
    prerequisites: str
    reference: str = _RHINO
    service: str = ""  # service principal the passed role must trust
    # What the snapshot can never show. It becomes a condition of every step found this way.
    assumption: str = ""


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
    Technique("iam-update-saml-provider", "Replace the metadata of a SAML provider that a role trusts", "role", ("iam:UpdateSAMLProvider",), "A role trusts a SAML provider of the caller's account.", "https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateSAMLProvider.html"),
    Technique("iam-modify-assumable-role", "Add permissions to a role one can assume", "assumable_role", ("sts:AssumeRole", "iam:AttachRolePolicy or iam:PutRolePolicy"), "The caller can already assume the role."),
    # Pass a role to a service that runs the caller's code
    Technique("passrole-ec2", "Launch an instance with a privileged role", "pass_role", ("iam:PassRole", "ec2:RunInstances"), "The role has an instance profile and trusts EC2.", _PASSROLE, "ec2.amazonaws.com"),
    Technique("passrole-lambda-invoke", "Create and invoke a function with a privileged role", "pass_role", ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"), "The role trusts Lambda.", _PASSROLE, "lambda.amazonaws.com"),
    Technique("passrole-lambda-permission", "Create a function with a privileged role and let another account invoke it", "pass_role", ("iam:PassRole", "lambda:CreateFunction", "lambda:AddPermission"), "The role trusts Lambda.", _PASSROLE, "lambda.amazonaws.com"),
    Technique("passrole-lambda-event", "Create a function with a privileged role and connect an event source", "pass_role", ("iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"), "The role trusts Lambda and can read the event source.", _PASSROLE, "lambda.amazonaws.com", "the role must be able to read a queue, stream or table that the caller can write to"),
    Technique("passrole-ecs", "Run a container task with a privileged role", "pass_role", ("iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"), "The role trusts ECS tasks and a cluster exists.", _PASSROLE, "ecs-tasks.amazonaws.com", "an ECS cluster must exist (clusters are not collected)"),
    Technique("passrole-glue-job", "Create and start a Glue job with a privileged role", "pass_role", ("iam:PassRole", "glue:CreateJob", "glue:StartJobRun"), "The role trusts Glue.", _PASSROLE, "glue.amazonaws.com"),
    Technique("passrole-cloudformation", "Create a stack that acts with a privileged role", "pass_role", ("iam:PassRole", "cloudformation:CreateStack"), "The role trusts CloudFormation.", _PASSROLE, "cloudformation.amazonaws.com"),
    Technique("passrole-codebuild", "Create and start a build project with a privileged role", "pass_role", ("iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"), "The role trusts CodeBuild.", _PASSROLE, "codebuild.amazonaws.com"),
    Technique("passrole-sagemaker", "Create and open a notebook with a privileged role", "pass_role", ("iam:PassRole", "sagemaker:CreateNotebookInstance", "sagemaker:CreatePresignedNotebookInstanceUrl"), "The role trusts SageMaker.", _PASSROLE, "sagemaker.amazonaws.com"),
    Technique("passrole-states", "Create and start a state machine with a privileged role", "pass_role", ("iam:PassRole", "states:CreateStateMachine", "states:StartExecution"), "The role trusts Step Functions.", _PASSROLE, "states.amazonaws.com"),
    Technique("passrole-ec2-spot", "Request a spot instance with a privileged role", "pass_role", ("iam:PassRole", "ec2:RequestSpotInstances"), "The role has an instance profile and trusts EC2.", _PASSROLE, "ec2.amazonaws.com"),
    Technique("passrole-autoscaling", "Let an Auto Scaling group launch instances with a privileged role", "pass_role", ("iam:PassRole", "autoscaling:CreateLaunchConfiguration", "autoscaling:CreateAutoScalingGroup"), "The role has an instance profile and trusts EC2.", "https://docs.aws.amazon.com/autoscaling/ec2/userguide/launch-configurations.html", "ec2.amazonaws.com", "the account must still accept new launch configurations (AWS refuses them in accounts created since October 2024)"),
    Technique("passrole-glue-session", "Run statements in a Glue session with a privileged role", "pass_role", ("iam:PassRole", "glue:CreateSession", "glue:RunStatement"), "The role trusts Glue.", _PASSROLE, "glue.amazonaws.com"),
    Technique("passrole-sagemaker-training", "Run a training container with a privileged role", "pass_role", ("iam:PassRole", "sagemaker:CreateTrainingJob"), "The role trusts SageMaker.", _PASSROLE, "sagemaker.amazonaws.com"),
    # Change something that a service already runs with a role; iam:PassRole is not needed
    Technique("cloudformation-update-stack", "Update a stack that acts with a privileged role", "service_resource", ("cloudformation:UpdateStack",), "The stack has a service role.", _STACK_ROLE, "cloudformation.amazonaws.com"),
    Technique("cloudformation-change-set", "Change a stack that acts with a privileged role through a change set", "service_resource", ("cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet"), "The stack has a service role.", _STACK_ROLE, "cloudformation.amazonaws.com"),
    Technique("codebuild-start-build", "Start a build with commands of one's own", "service_resource", ("codebuild:StartBuild",), "The build project has a service role.", "https://docs.aws.amazon.com/codebuild/latest/APIReference/API_StartBuild.html", "codebuild.amazonaws.com"),
    Technique("codebuild-update-project", "Change the commands of a build project", "service_resource", ("codebuild:UpdateProject",), "The build project has a service role.", "https://docs.aws.amazon.com/codebuild/latest/APIReference/API_UpdateProject.html", "codebuild.amazonaws.com", "a build must start afterwards, by codebuild:StartBuild or by the project's normal trigger"),
    # Take over a workload and thereby its role
    Technique("ssm-send-command", "Run commands on an instance through Systems Manager", "compute", ("ssm:SendCommand",), "The instance is managed by Systems Manager.", "https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command.html"),
    Technique("ssm-start-session", "Open a session on an instance through Systems Manager", "compute", ("ssm:StartSession",), "The instance is managed by Systems Manager.", "https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html"),
    Technique("ec2-user-data", "Replace an instance's user data and restart it", "compute", ("ec2:ModifyInstanceAttribute", "ec2:StopInstances", "ec2:StartInstances"), "The instance runs its user data at boot.", "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html"),
    Technique("lambda-update-code", "Replace the code of a function", "compute", ("lambda:UpdateFunctionCode",), "The function is invoked afterwards, by the caller or by its normal trigger."),
    Technique("lambda-update-configuration", "Load a layer into a function", "compute", ("lambda:UpdateFunctionConfiguration",), "The function is invoked afterwards, by the caller or by its normal trigger."),
    Technique("ec2-instance-connect", "Log in to an instance with a temporary SSH key", "compute", ("ec2-instance-connect:SendSSHPublicKey",), "The caller reaches the SSH port, and the instance has EC2 Instance Connect.", "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-configure-IAM-role.html", assumption="EC2 Instance Connect must be installed on the instance (not readable)"),
    # Let the resource itself admit the caller
    Technique("s3-put-bucket-policy", "Rewrite a bucket policy to admit oneself", "resource_policy", ("s3:PutBucketPolicy",), "The bucket is in the caller's account.", "https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketPolicy.html"),
    Technique("secretsmanager-put-resource-policy", "Rewrite the policy of a secret to admit oneself", "resource_policy", ("secretsmanager:PutResourcePolicy",), "The secret is in the caller's account.", "https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutResourcePolicy.html"),
    Technique("kms-put-key-policy", "Rewrite the policy of a KMS key to decrypt a data store", "resource_policy", ("kms:PutKeyPolicy",), "The caller may read the data store except for its key, which is in the caller's account.", "https://docs.aws.amazon.com/kms/latest/APIReference/API_PutKeyPolicy.html"),
)  # fmt: skip

# Shown with every result, so that a missing path is not read as proof that there is none.
NOT_COVERED: tuple[tuple[str, str], ...] = (
    ("ecs:ExecuteCommand, ecs:UpdateService", "running containers and their roles are not collected"),
    ("glue:UpdateJob, glue:UpdateDevEndpoint, sagemaker:CreatePresignedNotebookInstanceUrl on an existing notebook", "existing jobs, endpoints and notebooks are not collected"),
    ("states:UpdateStateMachine, apprunner:UpdateService, datapipeline:PutPipelineDefinition", "existing workflows, services and pipelines are not collected"),
    ("ec2:CreateLaunchTemplateVersion, autoscaling:UpdateAutoScalingGroup", "launch templates and Auto Scaling groups are not collected"),
    ("ec2:AssociateIamInstanceProfile, ec2:ReplaceIamInstanceProfileAssociation", "needs code on an instance first; the combination is not evaluated"),
    ("ec2-instance-connect:SendSerialConsoleSSHPublicKey, ec2-instance-connect:OpenTunnel", "serial console access and Instance Connect endpoints are not collected"),
    ("s3:PutBucketAcl, s3:PutObjectAcl, kms:CreateGrant", "other ways to open a bucket or a key are not evaluated"),
    ("iam:DeactivateMFADevice, iam:CreateVirtualMFADevice", "removing a second factor is not evaluated; a password change stays conditional"),
    ("iam:DetachUserPolicy, iam:DeleteRolePolicy and similar", "removing a policy that denies something is not evaluated"),
    ("iam:PassRole to services outside the catalogue", "shown as a role that can be passed, not as an escalation"),
)  # fmt: skip

BY_ID = {t.id: t for t in TECHNIQUES}
