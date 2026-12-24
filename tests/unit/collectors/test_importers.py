from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from analyzers.checks import CHECKS, CheckContext, run_checks
from analyzers.correlation import CONTROLS, PROWLER_EQUIVALENT, correlate, path_context
from analyzers.model import SnapshotIndex
from attack_paths.analysis import RiskContext, analyze
from collectors import prowler_runner
from collectors.aws.session import AwsTarget
from collectors.base import CollectorError
from collectors.documents import DocumentError
from collectors.fixture import FixtureCollector
from collectors.importers import ExternalFinding, parse_custodian, parse_prowler, read_custodian_directory

SAMPLES = Path(__file__).parents[3] / "collectors" / "samples"
P = "222222222222"
BASTION = f"arn:aws:ec2:us-east-1:{P}:instance/i-bastion"


def ocsf(
    check: str, resource: str, code: str = "FAIL", severity: str = "High", **extra: Any
) -> dict[str, Any]:
    return {
        "metadata": {"event_code": check, "product": {"name": "Prowler", "version": "5.9.0"}},
        "severity": severity,
        "status": "New",
        "status_code": code,
        "status_detail": "detail",
        "finding_info": {"title": check.replace("_", " ")},
        "resources": [{"uid": resource, "region": "us-east-1", "type": "Other"}],
        "cloud": {"account": {"uid": P}, "region": "us-east-1"},
        "remediation": {"desc": "fix it", "references": ["aws do-it", "https://example.com/a"]},
        "time": 1_796_000_000,
        **extra,
    }


def prowler(*items: dict[str, Any]) -> list[ExternalFinding]:
    return parse_prowler(json.dumps(items).encode())


def test_prowler_sample_file() -> None:
    findings = parse_prowler((SAMPLES / "prowler-meridian.ocsf.json").read_bytes())
    assert {f.status for f in findings} == {"pass", "fail", "manual"}
    assert all(f.account_id and f.resource_id for f in findings)


def test_prowler_fields() -> None:
    finding = prowler(ocsf("some_check", BASTION))[0]
    assert (finding.source_version, finding.status, finding.severity) == ("5.9.0", "fail", "high")
    assert finding.reference == "https://example.com/a" and finding.observed_at
    assert not finding.muted
    assert prowler(ocsf("some_check", BASTION, status="Suppressed"))[0].muted


@pytest.mark.parametrize("link", ["javascript:alert(1)", "http://example.com", "data:text/html,x", 5, None])
def test_only_https_links_are_kept(link: Any) -> None:
    item = ocsf("c", BASTION)
    item["remediation"]["references"] = [link]
    assert prowler(item)[0].reference == ""


@pytest.mark.parametrize(
    "document",
    [
        {},
        [1],
        [{}],
        [{"metadata": {"product": {"name": "Other"}}}],
        [{**ocsf("c", "r"), "status_code": "MAYBE"}],
        [{"metadata": []}],
    ],
)
def test_other_documents_are_refused(document: Any) -> None:
    with pytest.raises(DocumentError):
        parse_prowler(json.dumps(document).encode())


def custodian(resource: str, resources: Any, **policy: Any) -> list[ExternalFinding]:
    metadata = {
        "policy": {"name": "p", "resource": resource, **policy},
        "version": "0.9.40",
        "config": {"account_id": P, "region": "us-east-1", "assume_role": "arn:secret"},
        "execution": {"start": 1_796_000_000.5},
    }
    return parse_custodian(json.dumps(metadata).encode(), json.dumps(resources).encode())


@pytest.mark.parametrize(
    ("resource", "item", "expected"),
    [
        ("aws.ec2", {"InstanceId": "i-bastion"}, BASTION),
        ("ec2", {"InstanceId": "i-bastion"}, BASTION),
        ("aws.s3", {"Name": "data"}, "arn:aws:s3:::data"),
        ("aws.iam-role", {"Arn": "arn:x"}, "arn:x"),
        ("aws.kms-key", {"Arn": "arn:k"}, "arn:k"),
        ("aws.account", {"account_id": P}, f"arn:aws:iam::{P}:root"),
        ("aws.sqs", {"QueueUrl": "q"}, "sqs#0"),
        ("azure.vm", {"id": "/subscriptions/x"}, "/subscriptions/x"),
    ],
)
def test_custodian_identifiers(resource: str, item: dict[str, Any], expected: str) -> None:
    finding = custodian(resource, [item], description="Text", metadata={"severity": "High"})[0]
    assert finding.resource_id == expected
    assert (finding.title, finding.severity, finding.status) == ("Text", "high", "fail")
    assert "arn:secret" not in json.dumps(finding.to_dict())


def test_custodian_bad_input() -> None:
    with pytest.raises(DocumentError):
        parse_custodian(b"{}", b"[]")
    with pytest.raises(DocumentError):
        custodian("aws.ec2", {})
    with pytest.raises(DocumentError):
        custodian("aws.ec2", [1])


def test_custodian_directory(tmp_path: Path) -> None:
    findings = read_custodian_directory(SAMPLES / "custodian")
    assert {f.check_id for f in findings} == {"ec2-missing-owner-tag", "role-unapproved-region"}
    with pytest.raises(DocumentError):
        read_custodian_directory(tmp_path)


# -- correlation ------------------------------------------------------------------------


def test_equivalents_name_real_checks() -> None:
    assert set(PROWLER_EQUIVALENT.values()) <= set(CHECKS)
    assert not set(CONTROLS) & set(PROWLER_EQUIVALENT)


@pytest.mark.parametrize(
    ("status", "native", "severity", "relation", "raises"),
    [
        ("fail", "fail", "High", "confirms", False),
        ("pass", "pass", "High", "confirms", False),
        ("fail", "pass", "High", "contradicts", False),
        ("pass", "fail", "High", "contradicts", False),
        ("fail", "unknown", "High", "fills_gap", True),
        ("fail", "unknown", "Low", "fills_gap", False),
        ("fail", None, "Critical", "new", True),
        ("fail", None, "Medium", "new", False),
        ("pass", None, "Critical", "new", False),
        ("manual", "fail", "High", "new", False),
    ],
)
def test_relations(status: str, native: str | None, severity: str, relation: str, raises: bool) -> None:
    index = SnapshotIndex(FixtureCollector("meridian-week-1").collect())
    finding = prowler(ocsf("ec2_instance_imdsv2_enabled", BASTION, status.upper(), severity))[0]
    link = correlate(finding, index, {("ec2-imdsv2", BASTION): native} if native else {})
    assert (link.relation, link.raises_risk, link.asset_id) == (relation, raises, BASTION)


def test_muted_and_unmatched_findings_never_raise_risk() -> None:
    index = SnapshotIndex(FixtureCollector("meridian-week-1").collect())
    muted = prowler(ocsf("x", BASTION, severity="Critical", status="Suppressed"))[0]
    assert not correlate(muted, index, {}).raises_risk
    gone = prowler(ocsf("x", "arn:aws:ec2:us-east-1:9:instance/i-0"))[0]
    assert correlate(gone, index, {}).relation == "unmatched"
    account = prowler(ocsf("x", P))[0]
    assert correlate(account, index, {}).asset_id == f"arn:aws:iam::{P}:root"


def test_imported_findings_raise_and_lower_path_risk() -> None:
    snapshot = FixtureCollector("meridian-week-1").collect()
    snapshot.assets = [
        a for a in snapshot.assets if a.type not in ("aws.guardduty.detector", "aws.config.recorder")
    ]
    index = SnapshotIndex(snapshot)
    before = {p.path.key: p.risk.score for p in analyze(snapshot).paths}

    def after(*items: dict[str, Any]) -> dict[str, int]:
        found = prowler(*items)
        weaknesses, controls = path_context((f, correlate(f, index, {})) for f in found)
        result = analyze(snapshot, RiskContext(weaknesses=weaknesses, confirmed_controls=controls))
        return {p.path.key: p.risk.score for p in result.paths}

    raised = after(ocsf("ec2_instance_secrets_user_data", BASTION, severity="Critical"))
    assert raised.keys() == before.keys()
    changed = [k for k in before if raised[k] != before[k]]
    assert changed and all(raised[k] > before[k] for k in changed)

    guard = ocsf("guardduty_is_enabled", f"arn:aws:guardduty:us-east-1:{P}:detector/1", "PASS")
    lowered = after(guard)
    assert any(lowered[k] < before[k] for k in before) and all(lowered[k] <= before[k] for k in before)
    # A failing region means the control is not confirmed.
    assert after(guard, {**guard, "status_code": "FAIL"}) == before


def test_native_failures_are_not_counted_twice() -> None:
    snapshot = FixtureCollector("meridian-week-1").collect()
    index = SnapshotIndex(snapshot)
    native = {(r.check_id, r.asset_id): r.status.value for r in run_checks(CheckContext(index))}
    finding = prowler(ocsf("ec2_instance_imdsv2_enabled", BASTION, severity="Critical"))[0]
    assert path_context([(finding, correlate(finding, index, native))])[0] == {}


# -- running Prowler ----------------------------------------------------------------------


def test_runner_needs_an_installation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(CollectorError, match="not installed"):
        prowler_runner.run(AwsTarget())


@pytest.fixture
def stand_in(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """A script that takes the place of Prowler and copies the sample to where Prowler writes."""
    program = tmp_path / "prowler"
    program.write_text(
        "#!/bin/sh\n"
        f'echo "$@" > {tmp_path}/arguments\nenv > {tmp_path}/environment\n'
        'for a in "$@"; do case "$a" in --output-directory=*) d="${a#*=}";; esac; done\n'
        f'[ -f {tmp_path}/fail ] && exit 1\ncp {SAMPLES}/prowler-meridian.ocsf.json "$d/result.ocsf.json"\n'
    )
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    return tmp_path


def test_runner_imports_the_result(stand_in: Path) -> None:
    findings = prowler_runner.run(AwsTarget(profile="audit", regions=("us-east-1",)))
    assert findings
    arguments = (stand_in / "arguments").read_text()
    assert "--output-formats json-ocsf" in arguments and "--profile=audit" in arguments
    (stand_in / "fail").touch()
    with pytest.raises(CollectorError, match="exit code 1"):
        prowler_runner.run(AwsTarget())


def test_runner_keeps_the_secrets_of_the_application(stand_in: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CSPM_SECRET_KEY", "application-secret")
    prowler_runner.run(AwsTarget())
    environment = (stand_in / "environment").read_text()
    assert "AWS_ACCESS_KEY_ID=testing" in environment and "CSPM_" not in environment


@pytest.mark.parametrize(
    "target",
    [
        AwsTarget(profile="a b"),
        AwsTarget(profile="x;id"),
        AwsTarget(role_arn="--shodan"),
        AwsTarget(regions=("--slack",)),
    ],
)
def test_runner_refuses_odd_values(stand_in: Path, target: AwsTarget) -> None:
    with pytest.raises(CollectorError, match="not valid"):
        prowler_runner.run(target)
    assert not (stand_in / "arguments").exists()
