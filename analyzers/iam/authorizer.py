"""Answers "can principal P do action A on resource R" from a snapshot.

Resolves the policies, organisation levels and request context that apply, then calls the
evaluator. Assumptions about the request that configuration cannot show are listed in
``REQUEST_ASSUMPTIONS`` and surfaced in the API.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from analyzers.iam.conditions import evaluate_block
from analyzers.iam.context import Context
from analyzers.iam.evaluator import (
    Decision,
    Layer,
    OrgLevels,
    Outcome,
    PolicySet,
    Principal,
    Request,
    evaluate,
)
from analyzers.iam.patterns import patterns_intersect, resource_match
from analyzers.iam.policy import Policy, PolicyError, names_action, parse_policy
from analyzers.iam.tri import Tri
from analyzers.model import Account, Asset, PolicyLevel, SnapshotIndex

REQUEST_ASSUMPTIONS = (
    "The caller uses TLS (aws:SecureTransport is true).",
    "The caller makes the request directly, not through another AWS service.",
    "No session policy or session tag was passed when the credentials were issued.",
)

POLICY_FIELD = {
    "aws.s3.bucket": "policy",
    "aws.kms.key": "policy",
    "aws.secretsmanager.secret": "policy",
    "aws.lambda.function": "policy",
    "aws.iam.role": "trust_policy",
}

_FULL_ACCESS = parse_policy(
    {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}},
    name="assumed full access in the external account",
)

# Condition keys that the configuration proves absent for callers without AWS credentials.
_ANONYMOUS_ABSENT = (
    "aws:PrincipalOrgID",
    "aws:PrincipalOrgPaths",
    "aws:PrincipalAccount",
    "aws:PrincipalArn",
    "aws:username",
    "aws:SourceVpc",
    "aws:SourceVpce",
    "aws:SourceArn",
    "aws:SourceAccount",
    "aws:SourceOrgID",
    "aws:MultiFactorAuthPresent",
    "aws:PrincipalServiceName",
    "aws:CalledVia",
)


@dataclass(frozen=True)
class DataAccess:
    """Outcome of reading or writing the contents of a data store."""

    decision: Decision
    action: str
    resource: str
    supporting: tuple[tuple[str, str, Decision], ...] = ()  # e.g. kms:Decrypt on the key

    @property
    def allowed(self) -> Tri:
        return self.decision.allowed


class Authorizer:
    def __init__(self, index: SnapshotIndex) -> None:
        self.index = index
        self.now = index.snapshot.collected_at
        self._policies: dict[tuple[str, str], Policy | None] = {}
        self._principals: dict[str, Principal] = {}
        self._levels: dict[tuple[str, str], OrgLevels] = {}
        self._contexts: dict[tuple[str, str | None], Context] = {}

    # -- policies ---------------------------------------------------------------

    def _parse(self, asset_id: str, name: str, document: Any, arn: str | None = None) -> Policy | None:
        """Parse and cache; an uninterpretable document is treated as unreadable."""
        key = (asset_id, name)
        if key not in self._policies:
            try:
                self._policies[key] = parse_policy(document, name=name, arn=arn)
            except PolicyError:
                self._policies[key] = None
        return self._policies[key]

    def managed_policy(self, arn: str) -> Policy | None:
        asset = self.index.assets.get(arn)
        if asset is None or asset.is_unknown("document") or asset.get("document") is None:
            return None
        return self._parse(arn, asset.name or arn, asset.config["document"], arn)

    def resource_policy(self, asset: Asset) -> tuple[Policy | None, bool]:
        """Return the policy and whether it is unknown."""
        name = POLICY_FIELD.get(asset.type)
        if name is None:
            return None, False
        if asset.is_unknown(name):
            return None, True
        document = asset.get(name)
        if document is None:
            return None, False
        parsed = self._parse(asset.id, f"{name.replace('_', ' ')} of {asset.name}", document)
        return parsed, parsed is None

    def entity_policies(self, asset: Asset) -> list[Policy | None]:
        policies: list[Policy | None] = []
        for name in ("inline_policies", "attached_policies"):
            if asset.is_unknown(name):
                policies.append(None)
        for inline in asset.get("inline_policies", []):
            policies.append(self._parse(asset.id, f"{asset.name}/{inline['name']}", inline["document"]))
        policies.extend(self.managed_policy(arn) for arn in asset.get("attached_policies", []))
        return policies

    def identity_policies(self, asset: Asset) -> list[Policy | None]:
        policies = self.entity_policies(asset)
        if asset.type == "aws.iam.user" and asset.is_unknown("groups"):
            policies.append(None)
        for group_arn in asset.get("groups", []):
            group = self.index.assets.get(group_arn)
            policies.extend(self.entity_policies(group) if group else [None])
        return policies

    def org_levels(self, account: Account | None, kind: str) -> Sequence[PolicySet] | None:
        if account is None:
            return None
        if account.org_state in ("none", "management"):
            return ()
        levels: list[PolicyLevel] | None = getattr(account, kind)
        if levels is None:
            return None
        key = (account.id, kind)
        if key not in self._levels:
            self._levels[key] = OrgLevels(
                [self._parse(f"{kind}:{level.target}", p.name, p.document, p.arn) for p in level.policies]
                for level in levels
            )
        return self._levels[key]

    # -- principals -------------------------------------------------------------

    def principal(self, arn: str) -> Principal:
        if arn not in self._principals:
            self._principals[arn] = self._build_principal(self.index.assets[arn])
        return self._principals[arn]

    def _build_principal(self, asset: Asset) -> Principal:
        is_role = asset.type == "aws.iam.role"
        account = self.index.accounts.get(asset.account_id)
        boundary_arn = asset.get("boundary")
        values: dict[str, Any] = {
            "aws:PrincipalArn": asset.id,
            "aws:PrincipalAccount": asset.account_id,
            "aws:PrincipalType": "AssumedRole" if is_role else "User",
            "aws:PrincipalIsAWSService": "false",
            **self._common_context(),
            **{f"aws:PrincipalTag/{k}": v for k, v in asset.tags.items()},
        }
        absent = ["aws:PrincipalServiceName", "aws:CalledVia", "aws:SourceArn", "aws:SourceAccount"]
        if is_role:
            absent.append("aws:username")
        else:
            values["aws:username"] = asset.name
        if account and account.org_id:
            values["aws:PrincipalOrgID"] = account.org_id
        elif account and account.org_state == "none":
            absent.append("aws:PrincipalOrgID")
        return Principal(
            kind="role" if is_role else "user",
            id=asset.id,
            account_id=asset.account_id,
            identity_policies=self.identity_policies(asset),
            boundary=self.managed_policy(boundary_arn) if boundary_arn else None,
            has_boundary=None if asset.is_unknown("boundary") else boundary_arn is not None,
            scp_levels=self.org_levels(account, "scp_levels"),
            service_linked=bool(asset.get("service_linked", False)),
            context=Context(values, absent, ["aws:PrincipalTag/"]),
        )

    def _common_context(self) -> dict[str, str]:
        return {
            "aws:SecureTransport": "true",
            "aws:ViaAWSService": "false",
            "aws:CurrentTime": self.now.isoformat(),
            "aws:EpochTime": str(int(self.now.timestamp())),
        }

    @cached_property
    def anonymous(self) -> Principal:
        values = {
            **self._common_context(),
            "aws:PrincipalType": "Anonymous",
            "aws:PrincipalIsAWSService": "false",
        }
        return Principal("anonymous", "*", context=Context(values, _ANONYMOUS_ABSENT, ["aws:PrincipalTag/"]))

    def external(self, arn: str, account_id: str) -> Principal:
        """A principal outside the snapshot; its own account is assumed to allow everything."""
        values = {
            **self._common_context(),
            "aws:PrincipalArn": arn,
            "aws:PrincipalAccount": account_id,
            "aws:PrincipalIsAWSService": "false",
        }
        return Principal(
            kind="user" if ":user/" in arn else "role",
            id=arn,
            account_id=account_id,
            identity_policies=[_FULL_ACCESS],
            context=Context(values, ["aws:PrincipalServiceName", "aws:CalledVia"]),
        )

    def service(self, name: str) -> Principal:
        values = {
            **self._common_context(),
            "aws:PrincipalIsAWSService": "true",
            "aws:PrincipalServiceName": name,
        }
        return Principal("service", name, context=Context(values))

    # -- requests ---------------------------------------------------------------

    def _resource_context(self, resource: str, asset: Asset | None) -> Context:
        key = (resource, asset.id if asset else None)
        if key not in self._contexts:
            if len(self._contexts) >= 100_000:
                self._contexts.clear()
            self._contexts[key] = self._build_resource_context(resource, asset)
        return self._contexts[key]

    def _build_resource_context(self, resource: str, asset: Asset | None) -> Context:
        values: dict[str, Any] = {}
        prefixes: list[str] = []
        parts = resource.split(":", 5)
        if len(parts) == 6:
            region = parts[3] or (asset.region if asset and asset.region != "global" else "")
            if parts[2] in ("iam", "sts"):
                region = region or "us-east-1"
            if region:
                values["aws:RequestedRegion"] = region
        if asset is not None:
            account = self.index.accounts.get(asset.account_id)
            values["aws:ResourceAccount"] = asset.account_id
            if account and account.org_id:
                values["aws:ResourceOrgID"] = account.org_id
            families = ["aws:ResourceTag/", f"{asset.type.split('.')[1]}:ResourceTag/", "ssm:ResourceTag/"]
            for family in families:
                values.update({f"{family}{k}": v for k, v in asset.tags.items()})
            if not asset.is_unknown("tags"):
                prefixes = families
            if asset.type in ("aws.iam.user", "aws.iam.role") and asset.get("boundary"):
                values["iam:PermissionsBoundary"] = asset.config["boundary"]
        absent = ["iam:PermissionsBoundary"] if asset and "iam:PermissionsBoundary" not in values else []
        return Context(values, absent, prefixes)

    def check(
        self,
        principal: Principal,
        action: str,
        resource: str,
        asset: Asset | None = None,
        context: dict[str, str] | None = None,
        account_id: str | None = None,
        policy: Policy | None = None,
        unknown: bool = False,
    ) -> Decision:
        """Evaluate one request. ``asset`` supplies the resource policy, tags and account;
        ``policy`` replaces the resource policy to test a hypothetical one; ``unknown`` says that
        the resource may have a policy that was not collected."""
        owner = asset.account_id if asset else account_id or principal.account_id
        if asset is not None and policy is None:
            policy, unknown = self.resource_policy(asset)
        about = self._resource_context(resource, asset)
        return evaluate(
            Request(
                principal=principal,
                action=action,
                resource=resource,
                resource_account=owner,
                resource_policy=policy,
                resource_policy_unknown=unknown,
                rcp_levels=self.org_levels(self.index.accounts.get(owner or ""), "rcp_levels"),
                context=about.merged(Context(context)) if context else about,
            )
        )

    # -- data access ------------------------------------------------------------

    def object_scopes(self, principal: Principal, action: str, bucket: Asset) -> list[str]:
        """Object ARNs worth testing: the whole bucket plus narrower prefixes that policies name.

        A policy that allows only ``bucket/reports/*`` would be missed when testing
        ``bucket/*`` alone, and so would a deny on everything but ``bucket/public/*``.
        """
        base = f"{bucket.id}/"
        scopes = [f"{base}*"]
        policy, _ = self.resource_policy(bucket)
        for candidate in [*principal.identity_policies, policy]:
            for statement in candidate.statements if candidate else ():
                if not names_action(statement, action):
                    continue
                granted = statement.resources if statement.effect == "Allow" else statement.not_resources
                for pattern in granted or ():
                    if pattern.startswith(base) and "${" not in pattern:
                        scopes.append(pattern)
                    elif not resource_match(pattern, scopes[0]) and patterns_intersect(pattern, scopes[0]):
                        tail = pattern.rsplit("/", 1)[-1] if "/" in pattern else "*"
                        scopes.append(base + tail)
        return list(dict.fromkeys(scopes))

    def data_access(
        self, principal: Principal, asset: Asset, write: bool = False, object_arn: str | None = None,
        *, policy: Policy | None = None, key_policy: Policy | None = None,
    ) -> DataAccess | None:  # fmt: skip
        """Can the principal read (or write) the contents of ``asset``?  None if not a data store.

        For a bucket the best result over all object prefixes is returned, or the result for
        ``object_arn`` if one is given. ``policy`` and ``key_policy`` answer the question as if the
        policies of the asset and of its KMS key were replaced by these."""
        if asset.type == "aws.s3.bucket":
            action = "s3:PutObject" if write else "s3:GetObject"
            options = [
                (s, self.check(principal, action, s, asset, policy=policy))
                for s in ([object_arn] if object_arn else self.object_scopes(principal, action, asset))
            ]
            resource, decision = max(options, key=_informative)
            decision = self._public_access_block(principal, asset, decision)
            key, via = self._bucket_key(asset), f"s3.{asset.region}.amazonaws.com"
        elif asset.type == "aws.secretsmanager.secret":
            action = "secretsmanager:PutSecretValue" if write else "secretsmanager:GetSecretValue"
            resource, decision = asset.id, self.check(principal, action, asset.id, asset, policy=policy)
            key, via = asset.get("kms_key_arn"), f"secretsmanager.{asset.region}.amazonaws.com"
        elif asset.type == "aws.ssm.parameter":
            action = "ssm:PutParameter" if write else "ssm:GetParameter"
            resource, decision = asset.id, self.check(principal, action, asset.id, asset, policy=policy)
            key = asset.get("kms_key_arn") if asset.get("parameter_type") == "SecureString" else None
            via = f"ssm.{asset.region}.amazonaws.com"
        else:
            return None
        supporting: list[tuple[str, str, Decision]] = []
        if key and decision.possible:
            kms_action = "kms:GenerateDataKey" if write else "kms:Decrypt"
            kms = self._kms(principal, kms_action, key, via, asset, key_policy)
            supporting.append((kms_action, key, kms))
            decision = _both(decision, kms, f"{kms_action} on {key}")
        return DataAccess(decision, action, resource, tuple(supporting))

    def key_of(self, store: Asset) -> str | None:
        """The KMS key that the contents of a data store are encrypted with, as far as one is named."""
        if store.type == "aws.s3.bucket":
            return self._bucket_key(store)
        if store.type == "aws.ssm.parameter" and store.get("parameter_type") != "SecureString":
            return None
        return store.get("kms_key_arn")

    @staticmethod
    def _bucket_key(bucket: Asset) -> str | None:
        encryption = bucket.get("encryption") or {}
        return encryption.get("kms_key_arn") if encryption.get("algorithm") == "aws:kms" else None

    def _kms(
        self, principal: Principal, action: str, key_arn: str, via: str, store: Asset, policy: Policy | None = None
    ) -> Decision:  # fmt: skip
        key = self.index.assets.get(key_arn)
        if key is None:
            note = "the KMS key is not in the snapshot, so its policy is not known"
            return Decision(
                Outcome.CONDITIONAL,
                Tri.UNKNOWN,
                (),
                (),
                (f"{action} on {key_arn} must be allowed; {note}",),
                note,
            )
        if key.get("manager") == "AWS":
            # AWS managed keys serve only callers in the owning account, through the service.
            if principal.account_id == store.account_id:
                return Decision(Outcome.ALLOW, Tri.TRUE, (), (), (), "AWS managed key, same account")
            reason = "an AWS managed KMS key cannot be used from another account"
            return Decision(
                Outcome.IMPLICIT_DENY, Tri.FALSE, (Layer("resource", Tri.FALSE, reason),), (), (), reason
            )
        if key.get("state") not in (None, "Enabled"):
            reason = f"the KMS key is {key.get('state')}"
            return Decision(
                Outcome.IMPLICIT_DENY, Tri.FALSE, (Layer("resource", Tri.FALSE, reason),), (), (), reason
            )
        context = {"kms:ViaService": via}
        if principal.account_id:
            context["kms:CallerAccount"] = principal.account_id
        return self.check(principal, action, key_arn, key, context, policy=policy)

    # -- S3 public access block -------------------------------------------------

    def public_access_block(self, bucket: Asset, setting: str) -> Tri:
        """Effective setting: the stricter of the bucket's and the account's configuration."""
        account = self.index.assets.get(f"arn:aws:iam::{bucket.account_id}:root")
        sources = [(bucket, "public_access_block"), (account, "s3_public_access_block")]
        result = Tri.FALSE
        for asset, name in sources:
            if asset is None or asset.is_unknown(name):
                result = result | Tri.UNKNOWN
            else:
                result = result | Tri.of(bool((asset.get(name) or {}).get(setting)))
        return result

    def bucket_policy_is_public(self, bucket: Asset) -> bool:
        policy, _ = self.resource_policy(bucket)
        for statement in policy.statements if policy else ():
            if statement.effect == "Allow" and statement.principal and statement.principal.everyone:
                results = evaluate_block(statement.condition, self.anonymous.context)
                if all(r.result is Tri.TRUE for r in results):
                    return True
        return False

    def _public_access_block(self, principal: Principal, bucket: Asset, decision: Decision) -> Decision:
        """RestrictPublicBuckets limits a bucket with a public policy to its own account."""
        if not decision.possible or principal.account_id == bucket.account_id or principal.kind == "service":
            return decision
        if principal.kind != "anonymous" and not self.bucket_policy_is_public(bucket):
            return decision
        restricted = self.public_access_block(bucket, "restrict_public_buckets")
        if restricted is Tri.FALSE:
            return decision
        note = "S3 Block Public Access (RestrictPublicBuckets)"
        if restricted is Tri.UNKNOWN:
            text = f"{note} must be off; the setting could not be read"
            limit = Decision(Outcome.CONDITIONAL, Tri.UNKNOWN, (), (), (text,), text)
        else:
            text = f"blocked by {note}"
            limit = Decision(
                Outcome.IMPLICIT_DENY,
                Tri.FALSE,
                (Layer("public_access_block", Tri.FALSE, note),),
                (),
                (),
                text,
            )
        return _both(decision, limit, note)

    # -- administrative reach ---------------------------------------------------

    # Together these mean control over every permission, secret and object in the account.
    ADMIN_PROBES = (
        ("iam:PutRolePolicy", "arn:aws:iam::{account}:role/*"),
        ("iam:AttachRolePolicy", "arn:aws:iam::{account}:role/*"),
        ("s3:GetObject", "arn:aws:s3:::*"),
        ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1:{account}:secret:*"),
        ("ec2:RunInstances", "arn:aws:ec2:us-east-1:{account}:instance/*"),
    )

    def admin_access(self, principal: Principal, account_id: str, assume_identity: bool = False) -> Decision:
        """Is the principal an administrator of the account?

        Requires every probe to be allowed on every resource. With ``assume_identity`` the
        identity layer is taken as full access, which answers "would attaching
        AdministratorAccess be effective" given SCPs and the permissions boundary.
        """
        if assume_identity:
            extra: list[Policy | None] = [*principal.identity_policies, _FULL_ACCESS]
            principal = Principal(**{**principal.__dict__, "identity_policies": extra})
        context = {"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"}
        combined: Decision | None = None
        for action, pattern in self.ADMIN_PROBES:
            resource = pattern.format(account=account_id)
            decision = self.check(principal, action, resource, account_id=account_id, context=context)
            combined = decision if combined is None else _both(combined, decision, action)
            if combined.allowed is Tri.FALSE:
                break
        assert combined is not None
        return combined


def _both(first: Decision, second: Decision, label: str) -> Decision:
    """Both decisions must allow. Evidence of both is kept; the weaker decides the outcome."""
    allowed = first.allowed & second.allowed
    if allowed is Tri.TRUE:
        return Decision(
            first.outcome, allowed, first.layers, first.matches + second.matches, (), first.reason
        )
    weaker = second if second.allowed.value < first.allowed.value or first.allowed is Tri.TRUE else first
    requirements: Iterable[str] = ()
    if allowed is Tri.UNKNOWN:
        requirements = dict.fromkeys(first.requirements + second.requirements)
    reason = weaker.reason if weaker is first else f"{label}: {weaker.reason}"
    return Decision(
        weaker.outcome,
        allowed,
        first.layers + second.layers,
        first.matches + second.matches,
        tuple(requirements),
        reason,
    )


def _informative(option: tuple[str, Decision]) -> tuple[int, bool]:
    """Prefer the scope with the best outcome; among refusals, one with an explicit deny."""
    return option[1].allowed.value, option[1].outcome is Outcome.EXPLICIT_DENY
