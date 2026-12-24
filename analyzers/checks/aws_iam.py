"""Identity checks."""

from __future__ import annotations

from typing import Any

from analyzers.checks.framework import CheckContext, Verdict, check, failed, passed, unknown
from analyzers.iam.policy import PolicyError, parse_policy
from analyzers.iam.tri import Tri
from analyzers.model import Asset

IAM_GUIDE = "https://docs.aws.amazon.com/IAM/latest/UserGuide/"
BEST_PRACTICES = IAM_GUIDE + "best-practices.html"


@check(
    "iam-root-mfa", "Root user has MFA", "aws.account", "critical", reads=["root_mfa"], cis="1.5",
    rationale="The root user cannot be limited by IAM policies, so a stolen password alone gives full control.",
    remediation="Sign in as the root user and register a hardware or passkey MFA device, or remove root credentials centrally.",
    reference=IAM_GUIDE + "root-user-best-practices.html",
)  # fmt: skip
def root_mfa(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("root user has MFA") if asset.config["root_mfa"] else failed("root user has no MFA device")


@check(
    "iam-root-access-key", "Root user has no access keys", "aws.account", "critical", reads=["root_access_keys"], cis="1.4",
    rationale="A root access key is a long-lived credential with unrestricted permissions.",
    remediation="Delete the root access keys and use roles instead.",
    reference=IAM_GUIDE + "root-user-best-practices.html",
)  # fmt: skip
def root_access_key(asset: Asset, ctx: CheckContext) -> Verdict:
    count = asset.config["root_access_keys"]
    return (
        failed("root user has access keys", count=count) if count else passed("root user has no access keys")
    )


@check(
    "iam-password-length", "Password policy requires at least 14 characters", "aws.account", "medium", reads=["password_policy"],
    cis="1.8", rationale="Short passwords are easier to guess; without a policy AWS applies its weaker default.",
    remediation="Set a minimum length of 14 characters.",
    reference=IAM_GUIDE + "id_credentials_passwords_account-policy.html",
    cli="aws iam update-account-password-policy --minimum-password-length 14 --password-reuse-prevention 24",
    terraform='resource "aws_iam_account_password_policy" "this" {\n  minimum_password_length   = 14\n  password_reuse_prevention = 24\n}',
)  # fmt: skip
def password_length(asset: Asset, ctx: CheckContext) -> Verdict:
    policy = asset.config["password_policy"]
    if policy is None:
        return failed("no account password policy is set")
    length = policy.get("minimum_length") or 0
    return (passed if length >= 14 else failed)(f"minimum password length is {length}", minimum_length=length)


@check(
    "iam-password-reuse", "Password policy prevents reuse", "aws.account", "low", reads=["password_policy"], cis="1.9",
    rationale="Reused passwords keep working after they have leaked.",
    remediation="Remember the last 24 passwords.", reference=IAM_GUIDE + "id_credentials_passwords_account-policy.html",
    cli="aws iam update-account-password-policy --minimum-password-length 14 --password-reuse-prevention 24",
)  # fmt: skip
def password_reuse(asset: Asset, ctx: CheckContext) -> Verdict:
    policy = asset.config["password_policy"]
    remembered = (policy or {}).get("reuse_prevention") or 0
    return (passed if remembered >= 24 else failed)(
        f"the policy remembers {remembered} passwords", reuse_prevention=remembered
    )


@check(
    "iam-user-mfa", "Console users have MFA", "aws.iam.user", "high", reads=["password_enabled", "mfa_devices"], cis="1.10",
    rationale="A console password without a second factor can be phished or guessed.",
    remediation="Enrol an MFA device, or move the person to federated sign-in and delete the password.",
    reference=IAM_GUIDE + "id_credentials_mfa.html",
)  # fmt: skip
def user_mfa(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if not asset.config["password_enabled"]:
        return None
    count = asset.config["mfa_devices"]
    return passed("MFA is enabled", devices=count) if count else failed("console access without MFA")


@check(
    "iam-access-key-age", "Access keys are rotated within 90 days", "aws.iam.user", "medium", reads=["access_keys"], cis="1.14",
    rationale="The longer a key exists, the more places it may have leaked to.",
    remediation="Create a new key, switch the workload over, then deactivate and delete the old key. Prefer roles.",
    reference=IAM_GUIDE + "id-credentials-access-keys-update.html",
    cli="aws iam update-access-key --user-name <user> --access-key-id <key id> --status Inactive",
)  # fmt: skip
def access_key_age(asset: Asset, ctx: CheckContext) -> Verdict | None:
    active = [k for k in asset.config["access_keys"] if k["status"] == "Active"]
    if not active:
        return None
    oldest = max(ctx.age_days(k["created_at"]) for k in active)
    return (failed if oldest > 90 else passed)(
        f"oldest active access key is {oldest} days old", age_days=oldest
    )


@check(
    "iam-single-active-key", "Users have at most one active access key", "aws.iam.user", "low", reads=["access_keys"], cis="1.13",
    rationale="A second active key is often a forgotten one.", remediation="Deactivate the key that is not in use.",
    reference=IAM_GUIDE + "id_credentials_access-keys.html",
)  # fmt: skip
def single_key(asset: Asset, ctx: CheckContext) -> Verdict | None:
    active = [k for k in asset.config["access_keys"] if k["status"] == "Active"]
    if not active:
        return None
    return (failed if len(active) > 1 else passed)(f"{len(active)} active access key(s)")


@check(
    "iam-unused-key", "Access keys unused for 45 days are disabled", "aws.iam.user", "medium", reads=["access_keys"], cis="1.12",
    rationale="Unused credentials add exposure without a benefit, and nobody notices when they are misused.",
    remediation="Deactivate the key, then delete it.", reference=BEST_PRACTICES,
    cli="aws iam update-access-key --user-name <user> --access-key-id <key id> --status Inactive",
)  # fmt: skip
def unused_key(asset: Asset, ctx: CheckContext) -> Verdict | None:
    active = [k for k in asset.config["access_keys"] if k["status"] == "Active"]
    if not active:
        return None
    if any("last_used_at" not in k for k in active):
        return unknown("last use of an access key could not be read")
    idle = max(ctx.age_days(k["last_used_at"] or k["created_at"]) for k in active)
    return (failed if idle > 45 else passed)(f"longest idle active key: {idle} days", idle_days=idle)


@check(
    "iam-user-direct-policy", "Users get permissions through groups", "aws.iam.user", "low",
    reads=["inline_policies", "attached_policies"], cis="1.15",
    rationale="Permissions attached to single users are hard to review and tend to accumulate.",
    remediation="Move the policies to a group or, better, to a role.", reference=BEST_PRACTICES,
)  # fmt: skip
def direct_policy(asset: Asset, ctx: CheckContext) -> Verdict:
    names = [p["name"] for p in asset.config["inline_policies"]] + list(asset.config["attached_policies"])
    return (
        failed("policies are attached to the user directly", policies=names)
        if names
        else passed("no direct policies")
    )


@check(
    "iam-full-admin-policy", "No customer managed policy grants full administrator access", "aws.iam.policy", "high",
    reads=["document"], cis="1.16", rationale="A policy that allows every action on every resource defeats least privilege.",
    remediation="Replace the wildcard with the actions the holders use; IAM Access Analyzer can generate a policy from activity.",
    reference=BEST_PRACTICES,
)  # fmt: skip
def full_admin(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.get("aws_managed", False):
        return None
    try:
        policy = parse_policy(asset.config["document"])
    except PolicyError as exc:
        return unknown(f"policy could not be interpreted: {exc}")
    wide = [
        s.label
        for s in policy.statements
        if s.effect == "Allow" and "*" in s.actions and "*" in (s.resources or ())
    ]
    return (
        failed("allows every action on every resource", statements=wide)
        if wide
        else passed("no full wildcard")
    )


@check(
    "iam-privilege-escalation", "Identities cannot grant themselves administrator access", "aws.iam.user", "critical",
    rationale="Some permissions, alone or combined, let their holder become administrator although no policy says so.",
    remediation="Remove the named permission, limit it to specific resources, or apply a permissions boundary.",
    reference=IAM_GUIDE + "access_policies_boundaries.html",
)  # fmt: skip
def escalation_user(asset: Asset, ctx: CheckContext) -> Verdict:
    ways = ctx.escalations.get(asset.id, [])
    return failed(ways[0], ways=ways) if ways else passed("no known combination gives administrator access")


@check(
    "iam-role-privilege-escalation", "Roles cannot grant themselves administrator access", "aws.iam.role", "critical",
    rationale="Whoever controls a workload with such a role can become administrator of the account.",
    remediation="Remove the named permission, limit it to specific resources, or apply a permissions boundary.",
    reference=IAM_GUIDE + "access_policies_boundaries.html",
)  # fmt: skip
def escalation_role(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.get("service_linked", False):
        return None
    return escalation_user(asset, ctx)


def _trust(asset: Asset, ctx: CheckContext) -> Any:
    policy, _ = ctx.auth.resource_policy(asset)
    return policy


@check(
    "iam-role-trust-anyone", "Role trust policies do not admit every AWS account", "aws.iam.role", "critical",
    reads=["trust_policy"], rationale="A wildcard principal lets any AWS account assume the role.",
    remediation="Name the accounts or roles that need access.",
    reference=IAM_GUIDE + "reference_policies_elements_principal.html",
    cli="aws iam update-assume-role-policy --role-name <role> --policy-document file://trust.json",
)  # fmt: skip
def trust_anyone(asset: Asset, ctx: CheckContext) -> Verdict:
    policy = _trust(asset, ctx)
    if policy is None:
        return unknown("trust policy could not be interpreted")
    decision = ctx.auth.check(ctx.auth.external("arn:aws:iam::000000000000:role/anyone", "000000000000"),
                              "sts:AssumeRole", asset.id, asset)  # fmt: skip
    everyone = any(s.effect == "Allow" and s.principal and s.principal.everyone for s in policy.statements)
    if everyone and decision.allowed is Tri.TRUE:
        return failed("any AWS account can assume this role", decision=decision.to_dict())
    if everyone and decision.allowed is Tri.UNKNOWN:
        return failed(
            "the trust policy names everyone and relies on conditions",
            requirements=list(decision.requirements),
        )
    return passed("trust is limited to named principals")


@check(
    "iam-external-trust-external-id", "Trust of outside accounts requires an external ID", "aws.iam.role", "high",
    reads=["trust_policy"],
    rationale="Without an external ID a third party that serves many customers can be tricked into using your role "
    "for another customer (the confused deputy problem).",
    remediation="Add a condition on sts:ExternalId with a value unique to this relationship.",
    reference=IAM_GUIDE + "confused-deputy.html",
)  # fmt: skip
def external_id(asset: Asset, ctx: CheckContext) -> Verdict | None:
    policy = _trust(asset, ctx)
    if policy is None:
        return unknown("trust policy could not be interpreted")
    outside: list[str] = []
    protected: list[str] = []
    for statement in policy.statements:
        if statement.effect != "Allow" or not statement.principal:
            continue
        names = [a for a in statement.principal.aws if (o := _account(a)) and o not in ctx.index.accounts]
        keys = {k.lower() for keys in statement.condition.values() if isinstance(keys, dict) for k in keys}
        (protected if "sts:externalid" in keys else outside).extend(names)
    if outside:
        return failed("outside accounts can assume the role without an external ID", principals=outside)
    return passed("outside trust requires an external ID", principals=protected) if protected else None


def _account(principal: str) -> str | None:
    if principal.isdigit():
        return principal
    parts = principal.split(":")
    return parts[4] if len(parts) > 5 and parts[4].isdigit() else None


@check(
    "iam-oidc-subject", "Web identity trust is limited to specific subjects", "aws.iam.role", "critical", reads=["trust_policy"],
    rationale="Shared identity providers issue tokens to every tenant. Without a condition on the subject, any repository "
    "or workspace of the provider can assume the role.",
    remediation="Require the exact repository and branch or environment in the sub condition.",
    reference=IAM_GUIDE + "id_roles_create_for-idp_oidc.html",
)  # fmt: skip
def oidc_subject(asset: Asset, ctx: CheckContext) -> Verdict | None:
    policy = _trust(asset, ctx)
    if policy is None:
        return unknown("trust policy could not be interpreted")
    found: list[str] = []
    for statement in policy.statements:
        providers = [
            f
            for f in (statement.principal.federated if statement.principal else ())
            if ":oidc-provider/" in f
        ]
        for provider in providers if statement.effect == "Allow" else ():
            host = provider.split("oidc-provider/", 1)[1]
            values = [
                v
                for keys in statement.condition.values()
                for k, raw in keys.items()
                if k.lower() == f"{host}:sub".lower()
                for v in (raw if isinstance(raw, list) else [raw])
            ]
            if not values:
                return failed(f"no condition on {host}:sub", provider=provider)
            found.extend(values)
            wide = [v for v in values if v in ("*", "repo:*") or v.startswith(("*", "repo:*"))]
            if wide:
                return failed(f"the condition on {host}:sub admits every tenant", values=wide)
            if any("*" in v.split(":", 2)[1] for v in values if v.count(":") >= 1):
                return failed(f"the condition on {host}:sub admits a whole organisation", values=values)
    return passed("subjects are specific", values=found) if found else None


@check(
    "iam-unused-permissions", "Services a role may use were used in the last 90 days", "aws.iam.role", "low",
    reads=["last_accessed"], rationale="Permissions nobody uses only help an attacker.",
    remediation="Remove the services that were not used from the role's policies.",
    reference=IAM_GUIDE + "access_policies_access-advisor.html",
)  # fmt: skip
def unused_permissions(asset: Asset, ctx: CheckContext) -> Verdict | None:
    entries = asset.config["last_accessed"]
    if entries is None or asset.get("service_linked", False):
        return None  # last-accessed data was not collected for this role
    unused = [
        e["service"]
        for e in entries
        if not e["last_authenticated"] or ctx.age_days(e["last_authenticated"]) > 90
    ]
    if unused:
        return failed(f"{len(unused)} of {len(entries)} permitted services unused for 90 days", unused=unused)
    return passed("every permitted service was used")
