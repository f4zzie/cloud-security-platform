"""Documented 0-100 risk scores with a factor breakdown (see docs/ARCHITECTURE.md).

    path     = 100 x reachability x (0.30 exposure + 0.20 privilege + 0.30 sensitivity
               + 0.20 business impact) x (1 - 0.15 x compensating controls)
    finding  = 100 x severity x (0.40 + 0.60 x context)
    context  = 0.35 on attack path + 0.25 exposure + 0.25 sensitivity + 0.15 business impact

Every factor is between 0 and 1. Scores order work; they are not probabilities.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "informational"]

SENSITIVITY = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.1}
ENVIRONMENT = {"production": 1.0, "unknown": 0.6, "staging": 0.6, "development": 0.3}
SEVERITY = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.25, "informational": 0.05}
EXPOSURE = {"internet": 1.0, "external_account": 0.7, "identity_provider": 0.6, "user": 0.4}
ASSURANCE = {"VALIDATED": 1.0, "CONDITIONAL": 0.8, "THEORETICAL": 0.55}

PATH_WEIGHTS = {"exposure": 0.30, "privilege": 0.20, "sensitivity": 0.30, "business_impact": 0.20}
CONTEXT_WEIGHTS = {"on_attack_path": 0.35, "exposure": 0.25, "sensitivity": 0.25, "business_impact": 0.15}
MAX_COMPENSATION = 0.15


@dataclass(frozen=True)
class Factor:
    name: str
    value: float
    weight: float | None  # None for multipliers
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value": round(self.value, 3),
            "weight": self.weight,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class RiskScore:
    score: int
    severity: Severity
    factors: tuple[Factor, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "severity": self.severity,
            "factors": [f.to_dict() for f in self.factors],
        }


def severity_for(score: float) -> Severity:
    if score >= 70:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 30:
        return "medium"
    return "low" if score >= 10 else "informational"


def business_impact(environment: str, criticality: str | None) -> tuple[float, str]:
    if criticality:
        return SENSITIVITY[criticality], f"criticality set to {criticality} by a user"
    return ENVIRONMENT[environment], f"{environment} environment"


@dataclass(frozen=True)
class PathInputs:
    start_type: str
    assurance: str
    steps: int
    privilege: float
    privilege_reason: str
    sensitivity: str
    sensitivity_reason: str
    environment: str
    criticality: str | None = None
    reported_weaknesses: Sequence[str] = ()  # imported findings on nodes of the path
    controls: Sequence[tuple[str, float]] = ()  # compensating controls in place and their share


def score_path(inputs: PathInputs) -> RiskScore:
    decay = max(0.6, 1 - 0.04 * (inputs.steps - 1))
    boost = 0.15 if inputs.reported_weaknesses else 0.0
    reach = min(1.0, ASSURANCE[inputs.assurance] * decay + boost)
    reach_reason = f"{inputs.assurance.lower()} path of {inputs.steps} step(s)"
    if inputs.reported_weaknesses:
        reach_reason += f"; raised by imported findings: {', '.join(inputs.reported_weaknesses[:3])}"
    impact, impact_reason = business_impact(inputs.environment, inputs.criticality)
    controls = min(1.0, sum(share for _, share in inputs.controls))
    names = ", ".join(name for name, _ in inputs.controls) or "none confirmed"
    weighted = (
        Factor(
            "exposure",
            EXPOSURE[inputs.start_type],
            PATH_WEIGHTS["exposure"],
            f"starts at: {inputs.start_type.replace('_', ' ')}",
        ),
        Factor("privilege", inputs.privilege, PATH_WEIGHTS["privilege"], inputs.privilege_reason),
        Factor(
            "sensitivity",
            SENSITIVITY[inputs.sensitivity],
            PATH_WEIGHTS["sensitivity"],
            inputs.sensitivity_reason,
        ),
        Factor("business_impact", impact, PATH_WEIGHTS["business_impact"], impact_reason),
    )
    base = sum(f.value * (f.weight or 0) for f in weighted)
    score = round(100 * reach * base * (1 - MAX_COMPENSATION * controls))
    multipliers = (
        Factor("reachability", reach, None, reach_reason),
        Factor("compensating_controls", controls, None, names),
    )
    return RiskScore(score, severity_for(score), weighted + multipliers)


@dataclass(frozen=True)
class ContextInputs:
    """What surrounds an asset, used to rank findings and assets."""

    path_risk: int = 0  # highest score of a path through the asset
    exposure: float = 0.0
    exposure_reason: str = "not reachable from outside"
    sensitivity: str = "medium"
    sensitivity_reason: str = "default"
    environment: str = "unknown"
    criticality: str | None = None


def _context(inputs: ContextInputs) -> tuple[Factor, ...]:
    impact, impact_reason = business_impact(inputs.environment, inputs.criticality)
    on_path = f"on a path with risk {inputs.path_risk}" if inputs.path_risk else "on no attack path"
    return (
        Factor("on_attack_path", inputs.path_risk / 100, CONTEXT_WEIGHTS["on_attack_path"], on_path),
        Factor("exposure", inputs.exposure, CONTEXT_WEIGHTS["exposure"], inputs.exposure_reason),
        Factor(
            "sensitivity",
            SENSITIVITY[inputs.sensitivity],
            CONTEXT_WEIGHTS["sensitivity"],
            inputs.sensitivity_reason,
        ),
        Factor("business_impact", impact, CONTEXT_WEIGHTS["business_impact"], impact_reason),
    )


def score_finding(severity: Severity, inputs: ContextInputs) -> RiskScore:
    factors = _context(inputs)
    context = sum(f.value * (f.weight or 0) for f in factors)
    score = round(100 * SEVERITY[severity] * (0.40 + 0.60 * context))
    own = Factor("severity", SEVERITY[severity], None, f"{severity} by itself")
    return RiskScore(score, severity_for(score), (own, *factors))


def score_asset(worst_finding: Severity | None, inputs: ContextInputs) -> RiskScore:
    """An asset scores as high as its worst path or its worst finding in context."""
    finding = score_finding(worst_finding, inputs) if worst_finding else None
    score = max(inputs.path_risk, finding.score if finding else 0)
    reason = f"worst open finding is {worst_finding}" if worst_finding else "no open findings"
    factor = Factor("worst_finding", SEVERITY[worst_finding] if worst_finding else 0.0, None, reason)
    return RiskScore(score, severity_for(score), (factor, *_context(inputs)))
