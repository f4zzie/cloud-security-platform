"""Importers for Prowler (OCSF JSON) and Cloud Custodian output.

Field names follow Prowler's OCSF writer (``prowler/lib/outputs/ocsf/ocsf.py``) and Custodian's
execution context (``c7n/ctx.py``), both read on 2026-12-23.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from analyzers.risk import SEVERITY, Severity
from collectors.documents import DocumentError, load_json

MAX_FINDINGS = 50_000
MAX_POLICIES = 1_000

Source = Literal["prowler", "custodian"]
ResultStatus = Literal["pass", "fail", "manual"]


@dataclass(frozen=True)
class ExternalFinding:
    source: Source
    source_version: str
    check_id: str
    title: str
    status: ResultStatus
    severity: Severity
    account_id: str
    region: str
    resource_id: str
    resource_type: str
    message: str = ""
    remediation: str = ""
    reference: str = ""
    observed_at: str | None = None
    muted: bool = False

    @property
    def fingerprint(self) -> str:
        parts = (self.source, self.check_id, self.account_id, self.region, self.resource_id)
        return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "fingerprint": self.fingerprint}


def _text(value: Any, limit: int = 2000) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _severity(value: Any) -> Severity:
    name = str(value or "").lower()
    if name in SEVERITY:
        return cast(Severity, name)
    return "critical" if name == "fatal" else "informational" if name == "info" else "medium"


def _https(value: Any) -> str:
    """Only plain web links are kept, so that a report cannot place script URLs in the UI."""
    text = _text(value, 500)
    return text if text.startswith("https://") else ""


def _time(value: Any) -> str | None:
    if isinstance(value, int | float) and 0 < value < 4e9:
        return datetime.fromtimestamp(value, UTC).isoformat()
    return None


# -- Prowler ------------------------------------------------------------------------


def parse_prowler(raw: bytes) -> list[ExternalFinding]:
    document = load_json(raw)
    if not isinstance(document, list):
        raise DocumentError("expected a JSON array of OCSF findings (prowler --output-formats json-ocsf)")
    if len(document) > MAX_FINDINGS:
        raise DocumentError(f"at most {MAX_FINDINGS} findings can be imported at once")
    findings: list[ExternalFinding] = []
    for position, item in enumerate(document):
        if not isinstance(item, dict):
            raise DocumentError(f"entry {position} is not an object")
        metadata, cloud = _object(item.get("metadata")), _object(item.get("cloud"))
        product = _object(metadata.get("product"))
        check_id, code = _text(metadata.get("event_code"), 200), item.get("status_code")
        if product.get("name") != "Prowler" or not check_id or code not in ("PASS", "FAIL", "MANUAL"):
            raise DocumentError(f"entry {position} is not a Prowler OCSF finding")
        info, remediation = _object(item.get("finding_info")), _object(item.get("remediation"))
        links = [_https(r) for r in _items(remediation.get("references"))]
        for resource in _items(item.get("resources")):
            resource = _object(resource)
            findings.append(
                ExternalFinding(
                    source="prowler",
                    source_version=_text(product.get("version"), 40),
                    check_id=check_id,
                    title=_text(info.get("title"), 300) or check_id,
                    status=cast(ResultStatus, code.lower()),
                    severity=_severity(item.get("severity")),
                    account_id=_text(_object(cloud.get("account")).get("uid"), 100),
                    region=_text(resource.get("region") or cloud.get("region"), 60) or "global",
                    resource_id=_text(resource.get("uid"), 1000),
                    resource_type=_text(resource.get("type"), 200),
                    message=_text(item.get("status_detail") or item.get("message")),
                    remediation=_text(remediation.get("desc")),
                    reference=next((link for link in links if link), ""),
                    observed_at=_time(item.get("time")),
                    muted=item.get("status") == "Suppressed",
                )
            )
    return findings


# -- Cloud Custodian ----------------------------------------------------------------

# Custodian resource name -> (fields that may hold the identifier, ARN template)
_CUSTODIAN: dict[str, tuple[tuple[str, ...], str]] = {
    "ec2": (("InstanceId",), "arn:aws:ec2:{region}:{account}:instance/{id}"),
    "security-group": (("GroupId",), "arn:aws:ec2:{region}:{account}:security-group/{id}"),
    "vpc": (("VpcId",), "arn:aws:ec2:{region}:{account}:vpc/{id}"),
    "subnet": (("SubnetId",), "arn:aws:ec2:{region}:{account}:subnet/{id}"),
    "network-acl": (("NetworkAclId",), "arn:aws:ec2:{region}:{account}:network-acl/{id}"),
    "ebs": (("VolumeId",), "arn:aws:ec2:{region}:{account}:volume/{id}"),
    "ebs-snapshot": (("SnapshotId",), "arn:aws:ec2:{region}:{account}:snapshot/{id}"),
    "s3": (("Name",), "arn:aws:s3:::{id}"),
    "rds": (("DBInstanceArn",), "{id}"),
    "lambda": (("FunctionArn",), "{id}"),
    "app-elb": (("LoadBalancerArn",), "{id}"),
    "iam-user": (("Arn",), "{id}"),
    "iam-role": (("Arn",), "{id}"),
    "iam-group": (("Arn",), "{id}"),
    "iam-policy": (("Arn",), "{id}"),
    "kms-key": (("KeyArn", "Arn"), "{id}"),
    "secrets-manager": (("ARN",), "{id}"),
    "ssm-parameter": (("ARN",), "{id}"),
    "cloudtrail": (("TrailARN",), "{id}"),
    "account": (("account_id",), "arn:aws:iam::{id}:root"),
}


def parse_custodian(metadata_raw: bytes, resources_raw: bytes) -> list[ExternalFinding]:
    """One policy run: every resource that the policy matched is a failing finding.

    Custodian has no severity of its own; ``metadata.severity`` in the policy is used if present.
    """
    metadata, resources = _object(load_json(metadata_raw)), load_json(resources_raw)
    policy, config = _object(metadata.get("policy")), _object(metadata.get("config"))
    name, resource_type = _text(policy.get("name"), 200), _text(policy.get("resource"), 100)
    if not name or not resource_type:
        raise DocumentError("metadata.json does not describe a Custodian policy run")
    if not isinstance(resources, list):
        raise DocumentError("resources.json must hold a JSON array")
    if len(resources) > MAX_FINDINGS:
        raise DocumentError(f"at most {MAX_FINDINGS} resources can be imported at once")
    provider, _, short = resource_type.rpartition(".")
    fields, template = _CUSTODIAN.get(short, ((), "")) if provider in ("", "aws") else ((), "")
    account = _text(config.get("account_id"), 100)
    region = _text(config.get("region"), 60) or "global"
    findings = []
    for position, item in enumerate(resources):
        if not isinstance(item, dict):
            raise DocumentError(f"resource {position} is not an object")
        identifier = next((_text(item[f], 1000) for f in fields if item.get(f)), "")
        if identifier:
            resource_id = template.format(region=region, account=account, id=identifier)
        else:  # an unsupported type is kept and shown as unmatched rather than dropped
            keys = ("Arn", "ARN", "arn", "id", "Id", "Name", "name")
            resource_id = next((_text(item[k], 1000) for k in keys if item.get(k)), f"{short}#{position}")
        extra = _object(policy.get("metadata"))
        findings.append(
            ExternalFinding(
                source="custodian",
                source_version=_text(metadata.get("version"), 40),
                check_id=name,
                title=_text(policy.get("description"), 300) or name,
                status="fail",
                severity=_severity(extra.get("severity")),
                account_id=account,
                region=region,
                resource_id=resource_id,
                resource_type=resource_type,
                message=f"matched by Custodian policy {name}",
                observed_at=_time(_object(metadata.get("execution")).get("start")),
            )
        )
    return findings


def read_custodian_directory(root: Path) -> list[ExternalFinding]:
    """Import a whole Custodian output directory (command line only)."""
    findings: list[ExternalFinding] = []
    runs = sorted(root.rglob("metadata.json"))
    if not runs:
        raise DocumentError(f"no metadata.json below {root}")
    if len(runs) > MAX_POLICIES:
        raise DocumentError(f"at most {MAX_POLICIES} policy runs can be imported at once")
    for metadata in runs:
        resources = metadata.with_name("resources.json")
        if resources.is_file():
            findings += parse_custodian(metadata.read_bytes(), resources.read_bytes())
    return findings
