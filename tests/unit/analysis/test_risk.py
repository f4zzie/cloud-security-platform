"""The documented formulas, computed by hand."""

from __future__ import annotations

import itertools

import pytest

from analyzers.risk import (
    CONTEXT_WEIGHTS,
    PATH_WEIGHTS,
    ContextInputs,
    PathInputs,
    score_asset,
    score_finding,
    score_path,
    severity_for,
)

WORST = PathInputs("internet", "VALIDATED", 1, 1.0, "", "critical", "", "production")


def replace(inputs: PathInputs, **changes: object) -> PathInputs:
    return PathInputs(**{**inputs.__dict__, **changes})  # type: ignore[arg-type]


def test_weights_add_up_to_one() -> None:
    assert sum(PATH_WEIGHTS.values()) == pytest.approx(1)
    assert sum(CONTEXT_WEIGHTS.values()) == pytest.approx(1)


@pytest.mark.parametrize(
    ("score", "severity"),
    [(100, "critical"), (70, "critical"), (69, "high"), (50, "high"), (49, "medium"), (30, "medium"), (29, "low"),
     (10, "low"), (9, "informational"), (0, "informational")],
)  # fmt: skip
def test_severity_thresholds(score: int, severity: str) -> None:
    assert severity_for(score) == severity


@pytest.mark.parametrize(
    ("changes", "score"),
    [
        ({}, 100),
        ({"assurance": "CONDITIONAL"}, 80),
        ({"assurance": "THEORETICAL"}, 55),
        ({"steps": 3}, 92),
        ({"steps": 30}, 60),  # the decay stops at 0.6
        ({"start_type": "user"}, 82),  # 1 - 0.30 x 0.6
        ({"privilege": 0.1}, 82),
        ({"sensitivity": "medium"}, 85),
        ({"environment": "development"}, 86),
        ({"environment": "development", "criticality": "critical"}, 100),
        ({"controls": (("GuardDuty", 0.6), ("CloudTrail", 0.4))}, 85),
        ({"controls": (("GuardDuty", 0.8), ("CloudTrail", 0.8))}, 85),  # never more than 15 percent
        ({"assurance": "THEORETICAL", "reported_weaknesses": ("prowler: x",)}, 70),
        ({"reported_weaknesses": ("prowler: x",)}, 100),
    ],
)
def test_path_score(changes: dict[str, object], score: int) -> None:
    assert score_path(replace(WORST, **changes)).score == score


def test_stronger_assurance_never_scores_lower() -> None:
    order = ("THEORETICAL", "CONDITIONAL", "VALIDATED")
    for low, high in itertools.pairwise(order):
        assert (
            score_path(replace(WORST, assurance=low)).score < score_path(replace(WORST, assurance=high)).score
        )


def test_finding_score_grows_with_context_only_up_to_its_severity() -> None:
    quiet = ContextInputs(sensitivity="low", environment="development")
    worst = ContextInputs(path_risk=100, exposure=1.0, sensitivity="critical", environment="production")
    assert score_finding("critical", worst).score == 100
    assert score_finding("medium", worst).score == 50
    # 0.4 + 0.6 x (0.25 x 0.1 + 0.15 x 0.3) = 0.442
    assert score_finding("critical", quiet).score == 44


def test_every_factor_is_explained() -> None:
    for factor in (*score_path(WORST).factors[4:], *score_finding("high", ContextInputs()).factors):
        assert factor.reason


def test_asset_takes_the_worse_of_path_and_finding() -> None:
    assert score_asset(None, ContextInputs()).score == 0
    assert score_asset("low", ContextInputs(path_risk=64)).score == 64
    context = ContextInputs(path_risk=10, exposure=1.0)
    assert score_asset("critical", context).score == score_finding("critical", context).score
