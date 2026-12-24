"""Answers the questions of the IAM explorer: may this principal do this, and who else may."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from analyzers.iam.authorizer import REQUEST_ASSUMPTIONS, Authorizer
from analyzers.iam.evaluator import Decision, Principal
from analyzers.model import Asset

ANONYMOUS = "*"
_ACTION = re.compile(r"[A-Za-z0-9-]{1,64}:[A-Za-z0-9]{1,128}")
_DATA_ACTIONS = {
    "s3:getobject": ("aws.s3.bucket", False),
    "s3:putobject": ("aws.s3.bucket", True),
    "secretsmanager:getsecretvalue": ("aws.secretsmanager.secret", False),
    "secretsmanager:putsecretvalue": ("aws.secretsmanager.secret", True),
    "ssm:getparameter": ("aws.ssm.parameter", False),
    "ssm:putparameter": ("aws.ssm.parameter", True),
}
# Resources of these services can carry a policy of their own.
_WITH_POLICIES = frozenset(
    {"backup", "dynamodb", "ecr", "elasticfilesystem", "es", "events", "glue", "iam", "kinesis", "kms", "lambda",
     "logs", "s3", "secretsmanager", "sns", "sqs", "ssm"}
)  # fmt: skip


class QuestionError(ValueError):
    """The question cannot be evaluated; the message is safe to show."""


@dataclass(frozen=True)
class Answer:
    principal: str
    principal_name: str
    principal_kind: str
    account_id: str | None
    resource: str  # what was tested, e.g. the bucket prefix a policy names
    decision: Decision


class Explorer:
    assumptions = REQUEST_ASSUMPTIONS

    def __init__(self, auth: Authorizer) -> None:
        self.auth = auth
        self.index = auth.index

    def _resource(self, action: str, resource: str) -> tuple[str, Asset | None]:
        if not _ACTION.fullmatch(action):
            raise QuestionError("the action must look like s3:GetObject, without wildcards")
        if resource != "*" and not (resource.startswith("arn:") and resource.count(":") >= 5):
            raise QuestionError("the resource must be an ARN or *")
        asset = self.index.assets.get(resource)
        if asset is None and resource.startswith("arn:aws:s3:::"):
            asset = self.index.assets.get(resource.split("/", 1)[0])
        if asset is None and resource.startswith("arn:aws:s3:::"):
            raise QuestionError("the bucket is not part of this scan, so its account and policy are unknown")
        return resource, asset

    def _principal(self, principal: str) -> tuple[Principal, str, str]:
        if principal == ANONYMOUS:
            return self.auth.anonymous, "Anyone, without credentials", "anonymous"
        asset = self.index.assets.get(principal)
        if asset is None or asset.type not in ("aws.iam.user", "aws.iam.role"):
            raise QuestionError("the principal must be a user or role of this scan, or *")
        return self.auth.principal(principal), asset.name, asset.type.rsplit(".", 1)[-1]

    def check(self, principal: str, action: str, resource: str) -> Answer:
        tested, asset = self._resource(action, resource)
        who, name, kind = self._principal(principal)
        return self._answer(who, name, kind, action, tested, asset)

    def _answer(
        self, who: Principal, name: str, kind: str, action: str, resource: str, asset: Asset | None
    ) -> Answer:
        asset_type, write = _DATA_ACTIONS.get(action.lower(), (None, False))
        if asset is not None and asset.type == asset_type:
            # Reading data can also need a KMS key and pass S3 Block Public Access.
            within = resource if resource != asset.id else None
            access = self.auth.data_access(who, asset, write, within)
            assert access is not None
            return Answer(who.id, name, kind, who.account_id, access.resource, access.decision)
        account, unknown = None, False
        if asset is None and resource != "*":
            _, _, service, _, account, _ = resource.split(":", 5)
            unknown = service in _WITH_POLICIES
        decision = self.auth.check(who, action, resource, asset, account_id=account or None, unknown=unknown)
        return Answer(who.id, name, kind, who.account_id, resource, decision)

    def who_can(self, action: str, resource: str) -> Iterator[Answer]:
        """Every user, role and the anonymous caller, with the decision for each."""
        tested, asset = self._resource(action, resource)
        yield self._answer(*self._principal(ANONYMOUS), action, tested, asset)
        for kind in ("aws.iam.user", "aws.iam.role"):
            for item in self.index.of_type(kind):
                yield self._answer(*self._principal(item.id), action, tested, asset)
