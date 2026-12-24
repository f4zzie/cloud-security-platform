"""Data sensitivity and business environment, from tags with user overrides on top."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from analyzers.model import Asset

Level = Literal["critical", "high", "medium", "low"]
LEVELS: tuple[Level, ...] = ("critical", "high", "medium", "low")
SENSITIVE: tuple[Level, ...] = ("critical", "high")

# In order of precedence, if a resource carries several
_CLASSIFICATION_KEYS = (
    "dataclassification",
    "classification",
    "datasensitivity",
    "sensitivity",
    "confidentiality",
)
_VALUES: dict[str, Level] = {
    **dict.fromkeys(("restricted", "critical", "secret", "pii", "phi", "pci", "highlyconfidential"), "critical"),
    **dict.fromkeys(("confidential", "sensitive", "high", "private"), "high"),
    **dict.fromkeys(("internal", "medium", "moderate"), "medium"),
    **dict.fromkeys(("public", "low", "none", "nonsensitive"), "low"),
}  # fmt: skip
_TYPE_DEFAULT: dict[str, Level] = {"aws.secretsmanager.secret": "high"}

_ENVIRONMENT_KEYS = ("environment", "env", "stage")
_ENVIRONMENTS = {
    **dict.fromkeys(("prod", "production", "prd", "live"), "production"),
    **dict.fromkeys(("staging", "stage", "uat", "preprod"), "staging"),
    **dict.fromkeys(("dev", "development", "test", "sandbox", "qa"), "development"),
}


@dataclass(frozen=True)
class Override:
    sensitivity: Level | None = None
    criticality: Level | None = None


@dataclass(frozen=True)
class Classification:
    sensitivity: Level
    source: str  # where the level came from, shown to the user
    environment: str  # production, staging, development or unknown
    criticality: Level | None = None

    @property
    def sensitive(self) -> bool:
        return self.sensitivity in SENSITIVE


def _normalise(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def classify(
    asset: Asset,
    overrides: Mapping[str, Override] | None = None,
    account_tags: Mapping[str, str] | None = None,
) -> Classification:
    tags = {_normalise(k): _normalise(v) for k, v in asset.tags.items()}
    inherited = {_normalise(k): _normalise(v) for k, v in (account_tags or {}).items()}
    environment = next(
        (
            _ENVIRONMENTS[source[key]]
            for source in (tags, inherited)
            for key in _ENVIRONMENT_KEYS
            if source.get(key) in _ENVIRONMENTS
        ),
        "unknown",
    )
    override = (overrides or {}).get(asset.id, Override())
    if override.sensitivity:
        return Classification(override.sensitivity, "set by a user", environment, override.criticality)
    for key in _CLASSIFICATION_KEYS:
        if level := _VALUES.get(tags.get(key, "")):
            return Classification(level, f"tag {key}={tags[key]}", environment, override.criticality)
    if asset.type == "aws.ssm.parameter":
        secure = asset.get("parameter_type") == "SecureString"
        return Classification(
            "high" if secure else "medium",
            "default for this parameter type",
            environment,
            override.criticality,
        )
    level = _TYPE_DEFAULT.get(asset.type, "medium")
    return Classification(level, "default, no classification tag", environment, override.criticality)
