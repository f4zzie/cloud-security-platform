"""Parsing of IAM policy documents into typed statements."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from analyzers.iam.patterns import action_match


class PolicyError(ValueError):
    """The document is not a policy this evaluator can interpret."""


def _strings(value: Any, element: str) -> tuple[str, ...]:
    items = value if isinstance(value, list) else [value]
    if not all(isinstance(v, str) for v in items):
        raise PolicyError(f"{element} must be a string or a list of strings")
    return tuple(items)


@dataclass(frozen=True)
class PrincipalSpec:
    """A ``Principal`` or ``NotPrincipal`` element."""

    everyone: bool = False
    aws: tuple[str, ...] = ()
    service: tuple[str, ...] = ()
    federated: tuple[str, ...] = ()
    canonical: tuple[str, ...] = ()

    @staticmethod
    def parse(value: Any) -> PrincipalSpec:
        if value == "*":
            return PrincipalSpec(everyone=True)
        if not isinstance(value, dict):
            raise PolicyError("Principal must be '*' or an object")
        known = {"AWS", "Service", "Federated", "CanonicalUser"}
        if extra := set(value) - known:
            raise PolicyError(f"unknown principal type {sorted(extra)}")
        aws = _strings(value.get("AWS", []), "Principal.AWS")
        return PrincipalSpec(
            everyone="*" in aws,
            aws=tuple(a for a in aws if a != "*"),
            service=_strings(value.get("Service", []), "Principal.Service"),
            federated=_strings(value.get("Federated", []), "Principal.Federated"),
            canonical=_strings(value.get("CanonicalUser", []), "Principal.CanonicalUser"),
        )

    def labels(self) -> list[str]:
        out = ["*"] if self.everyone else []
        return [*out, *self.aws, *self.service, *self.federated, *self.canonical]


@dataclass(frozen=True)
class Statement:
    index: int
    effect: str
    sid: str = ""
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] | None = None
    resources: tuple[str, ...] | None = None
    not_resources: tuple[str, ...] | None = None
    principal: PrincipalSpec | None = None
    not_principal: PrincipalSpec | None = None
    condition: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return self.sid or f"statement {self.index + 1}"


@dataclass(frozen=True)
class Policy:
    """A parsed policy with the name shown in evidence."""

    name: str
    statements: tuple[Statement, ...]
    arn: str | None = None
    variables: bool = True  # Version 2012-10-17 is required for policy variables
    _naming: dict[str, tuple[Statement, ...]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    # Finished matches of the evaluator, see evaluator._certain_match
    certain: dict[tuple[str, int, str], Any] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def naming(self, action: str) -> tuple[Statement, ...]:
        """The statements whose Action or NotAction element covers the action; remembered, because an
        analysis asks the same policy about few actions but very many resources."""
        found = self._naming.get(action)
        if found is None:
            found = tuple(s for s in self.statements if names_action(s, action))
            self._naming[action] = found
        return found


def _statement(index: int, raw: Any) -> Statement:
    if not isinstance(raw, dict):
        raise PolicyError(f"statement {index + 1} is not an object")
    effect = raw.get("Effect")
    if effect not in ("Allow", "Deny"):
        raise PolicyError(f"statement {index + 1} has no valid Effect")
    if ("Action" in raw) == ("NotAction" in raw):
        raise PolicyError(f"statement {index + 1} needs exactly one of Action and NotAction")
    if "Resource" in raw and "NotResource" in raw:
        raise PolicyError(f"statement {index + 1} has both Resource and NotResource")
    if "Principal" in raw and "NotPrincipal" in raw:
        raise PolicyError(f"statement {index + 1} has both Principal and NotPrincipal")
    condition = raw.get("Condition") or {}
    if not isinstance(condition, dict):
        raise PolicyError(f"statement {index + 1} has a malformed Condition")
    return Statement(
        index=index,
        effect=effect,
        sid=str(raw.get("Sid", "")),
        actions=_strings(raw.get("Action", []), "Action"),
        not_actions=_strings(raw["NotAction"], "NotAction") if "NotAction" in raw else None,
        resources=_strings(raw["Resource"], "Resource") if "Resource" in raw else None,
        not_resources=_strings(raw["NotResource"], "NotResource") if "NotResource" in raw else None,
        principal=PrincipalSpec.parse(raw["Principal"]) if "Principal" in raw else None,
        not_principal=PrincipalSpec.parse(raw["NotPrincipal"]) if "NotPrincipal" in raw else None,
        condition=condition,
    )


def names_action(statement: Statement, action: str) -> bool:
    """Does the Action or NotAction element cover the action, whatever the effect?"""
    if statement.not_actions is not None:
        return not any(action_match(p, action) for p in statement.not_actions)
    return any(action_match(p, action) for p in statement.actions)


def parse_policy(document: dict[str, Any] | str, name: str = "policy", arn: str | None = None) -> Policy:
    if isinstance(document, str):
        document = load_document(document)
    if not isinstance(document, dict):
        raise PolicyError("policy document is not an object")
    raw = document.get("Statement", [])
    statements = raw if isinstance(raw, list) else [raw]
    return Policy(
        name=name,
        arn=arn,
        statements=tuple(_statement(i, s) for i, s in enumerate(statements)),
        variables=document.get("Version") == "2012-10-17",
    )


def load_document(text: str) -> dict[str, Any]:
    """Decode a policy that an API returned as plain or URL-encoded JSON."""
    try:
        loaded = json.loads(text if text.lstrip().startswith("{") else unquote(text))
    except ValueError as exc:
        raise PolicyError("policy document is not valid JSON") from exc
    if not isinstance(loaded, dict):
        raise PolicyError("policy document is not an object")
    return loaded
