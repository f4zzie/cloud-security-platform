from __future__ import annotations

import pytest

from analyzers.model import Asset
from analyzers.sensitivity import Override, classify


def asset(kind: str = "aws.s3.bucket", config: dict[str, object] | None = None, **tags: str) -> Asset:
    return Asset(id="a", type=kind, account_id="1", region="global", name="a", tags=tags, config=config or {})


@pytest.mark.parametrize(
    ("tags", "level"),
    [
        ({"DataClassification": "Restricted"}, "critical"),
        ({"data-classification": "PII"}, "critical"),
        ({"data_classification": "Highly Confidential"}, "critical"),
        ({"Sensitivity": "confidential"}, "high"),
        ({"classification": "internal"}, "medium"),
        ({"Confidentiality": "public"}, "low"),
        ({"classification": "nonsense"}, "medium"),
        ({}, "medium"),
        ({"sensitivity": "public", "classification": "restricted"}, "critical"),  # fixed precedence
    ],
)
def test_classification_tags(tags: dict[str, str], level: str) -> None:
    assert classify(asset(**tags)).sensitivity == level


def test_defaults_by_type() -> None:
    assert classify(asset("aws.secretsmanager.secret")).sensitivity == "high"
    assert classify(asset("aws.ssm.parameter", {"parameter_type": "SecureString"})).sensitivity == "high"
    assert classify(asset("aws.ssm.parameter", {"parameter_type": "String"})).sensitivity == "medium"


def test_override_wins_and_is_named_as_the_source() -> None:
    result = classify(asset(classification="public"), {"a": Override("critical", "low")})
    assert (result.sensitivity, result.source, result.criticality) == ("critical", "set by a user", "low")


def test_environment_from_the_resource_then_the_account() -> None:
    assert classify(asset(Env="PRD")).environment == "production"
    assert classify(asset(), account_tags={"stage": "uat"}).environment == "staging"
    assert classify(asset(env="dev"), account_tags={"environment": "prod"}).environment == "development"
    assert classify(asset(env="odd")).environment == "unknown"
