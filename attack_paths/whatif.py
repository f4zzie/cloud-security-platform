"""Apply proposed fixes to an in-memory copy of a snapshot and recompute the paths.

Nothing here can reach a cloud API: the input and output are plain data.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from analyzers.model import Asset, Snapshot
from attack_paths.analysis import Analysis, RiskContext, ScoredPath, analyze
from attack_paths.engine import Bounds
from attack_paths.graph import Fix


class FixError(ValueError):
    """The fix does not apply to this snapshot."""


def _statements(document: dict[str, Any]) -> list[dict[str, Any]]:
    raw = document.get("Statement", [])
    return raw if isinstance(raw, list) else [raw]


def _remove_ingress(asset: Asset, params: dict[str, Any]) -> None:
    low, high = params["ports"]
    peer = params["peer"]
    found = False
    for rule in asset.config["ingress"]:
        rule_low = 0 if rule["from_port"] in (None, -1) else rule["from_port"]
        rule_high = 65535 if rule["to_port"] in (None, -1) else rule["to_port"]
        if (rule_low, rule_high) != (low, high):
            continue
        for field in ("cidrs", "ipv6_cidrs", "sg_refs"):
            if peer in rule.get(field, []):
                rule[field] = [p for p in rule[field] if p != peer]
                found = True
    if not found:
        raise FixError(f"{asset.name} has no ingress rule for {peer} on ports {low}-{high}")


def _deny_actions(asset: Asset, params: dict[str, Any]) -> None:
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": params["actions"], "Resource": params["resource"]}],
    }
    policies: list[dict[str, Any]] = asset.get("inline_policies", [])
    added = {"name": f"what-if-deny-{len(policies)}", "document": document}
    asset.config["inline_policies"] = [*policies, added]


def _detach_policies(asset: Asset, params: dict[str, Any]) -> None:
    names = set(params["policies"])
    attached, inline = asset.config["attached_policies"], asset.config["inline_policies"]
    asset.config["attached_policies"] = [a for a in attached if a not in names]
    asset.config["inline_policies"] = [p for p in inline if p["name"] not in names]
    if len(asset.config["attached_policies"]) + len(asset.config["inline_policies"]) == len(attached) + len(
        inline
    ):
        raise FixError(f"none of the policies is attached to {asset.name}")


def _remove_trust(asset: Asset, params: dict[str, Any]) -> None:
    statement = _statement_at(asset, "trust_policy", params["statement"])
    label = params["principal"]
    principal: Any = statement.get("Principal")
    if principal == "*" and label == "*":
        statement["Principal"] = {}
        return
    found = False
    for kind, names in list(principal.items()) if isinstance(principal, dict) else []:
        values = names if isinstance(names, list) else [names]
        if label in values:
            found = True
            principal[kind] = [v for v in values if v != label]
    if not found:
        raise FixError(f"{label} is not in the trust policy of {asset.name}")


def _restrict_trust(asset: Asset, params: dict[str, Any]) -> None:
    statement = _statement_at(asset, "trust_policy", params["statement"])
    condition = statement.setdefault("Condition", {})
    for keys in condition.values():  # the exact value replaces looser tests of the same key
        for key in [k for k in keys if k.lower() == params["key"].lower()]:
            del keys[key]
    condition.setdefault(params["operator"], {})[params["key"]] = params["value"]


def _remove_policy_statement(asset: Asset, params: dict[str, Any]) -> None:
    _statement_at(asset, "policy", params["statement"])
    document: dict[str, Any] = asset.config["policy"]
    # Keep positions stable so that several fixes from one analysis can be combined.
    kept = [
        {"Effect": "Deny", "Action": "none:removed", "Resource": "*", "Principal": {}}
        if i == params["statement"]
        else s
        for i, s in enumerate(_statements(document))
    ]
    asset.config["policy"] = {**document, "Statement": kept}


def _statement_at(asset: Asset, name: str, position: int) -> dict[str, Any]:
    document = asset.config.get(name)
    statements = _statements(document) if document else []
    if not 0 <= position < len(statements):
        raise FixError(f"{asset.name} has no statement {position + 1} in its {name.replace('_', ' ')}")
    return statements[position]


def _block_public_access(asset: Asset, params: dict[str, Any]) -> None:
    names = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")
    asset.config["public_access_block"] = dict.fromkeys(names, True)
    asset.unknown.pop("public_access_block", None)


def _require_function_auth(asset: Asset, params: dict[str, Any]) -> None:
    url = asset.config.get("function_url")
    if not url:
        raise FixError(f"{asset.name} has no function URL")
    url["auth_type"] = "AWS_IAM"


def _detach_role(asset: Asset, params: dict[str, Any]) -> None:
    name = "instance_profile_arn" if asset.type == "aws.ec2.instance" else "role_arn"
    if not asset.config.get(name):
        raise FixError(f"{asset.name} has no role")
    asset.config[name] = None


_APPLY: dict[str, Callable[[Asset, dict[str, Any]], None]] = {
    "remove_ingress": _remove_ingress,
    "deny_actions": _deny_actions,
    "detach_policies": _detach_policies,
    "remove_trust": _remove_trust,
    "restrict_trust": _restrict_trust,
    "remove_policy_statement": _remove_policy_statement,
    "block_public_access": _block_public_access,
    "require_function_auth": _require_function_auth,
    "detach_role": _detach_role,
}


def apply_fixes(snapshot: Snapshot, fixes: Iterable[Fix]) -> Snapshot:
    """Return a changed deep copy; the input is never modified."""
    copy = snapshot.model_copy(deep=True)
    assets = {a.id: a for a in copy.assets}
    for fix in fixes:
        if fix.kind not in _APPLY:
            raise FixError(f"unknown fix kind {fix.kind!r}")
        if fix.target not in assets:
            raise FixError(f"{fix.target} is not in the snapshot")
        _APPLY[fix.kind](assets[fix.target], fix.params)
    return copy


@dataclass(frozen=True)
class WhatIf:
    before: Analysis
    after: Analysis
    fixes: tuple[Fix, ...]

    @property
    def removed(self) -> list[ScoredPath]:
        return [p for p in self.before.paths if p.path.key not in self.after.keys]

    @property
    def remaining(self) -> list[ScoredPath]:
        return [p for p in self.after.paths if p.path.key in self.before.keys]

    @property
    def appeared(self) -> list[ScoredPath]:
        """Paths that existed before but were not listed: implied by public access to the target,
        or beyond the per-pair limit. A fix never creates access."""
        return [p for p in self.after.paths if p.path.key not in self.before.keys]

    @property
    def risk_removed(self) -> int:
        return self.before.total_risk - self.after.total_risk

    @property
    def closed_pairs(self) -> set[tuple[str, str]]:
        return {p.path.pair for p in self.before.paths} - {p.path.pair for p in self.after.paths}


def simulate(
    before: Analysis, fixes: Iterable[Fix], context: RiskContext | None = None, bounds: Bounds | None = None
) -> WhatIf:
    chosen = tuple({f.id: f for f in fixes}.values())
    changed = apply_fixes(before.snapshot, chosen)
    return WhatIf(before, analyze(changed, context, bounds), chosen)
