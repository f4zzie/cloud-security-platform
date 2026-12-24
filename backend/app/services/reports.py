"""Reports of one scan as HTML, JSON or CSV."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from analyzers.checks import CHECKS
from attack_paths.escalation import NOT_COVERED
from backend.app import models as m
from backend.app.services import queries

MAX_PATHS = 25  # paths printed step by step in the HTML report; the others are listed
_environment = Environment(
    loader=PackageLoader("backend.app", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)

LIMITS = {
    "arrivals_per_node": "some resources can be reached in more ways than are followed",
    "max_steps": "some routes are longer than the longest one followed",
}

CSV_KINDS = ("paths", "findings", "assets")


def build(db: Session, scan: m.Scan) -> dict[str, Any]:
    paths = list(db.scalars(queries.paths_query(scan)))
    failing = db.scalars(queries.findings_query(scan, status="fail"))
    unknown = db.scalars(queries.findings_query(scan, status="unknown"))
    remediation = db.scalars(
        select(m.RemediationItem).where(m.RemediationItem.scope == scan.scope).order_by(m.RemediationItem.id)
    )
    external = m.ExternalFindingRow
    imported = db.scalars(select(external).where(external.scan_id == scan.id, external.status == "fail"))
    return {
        "generated_at": m.utcnow(),
        "scan": queries.scan_dict(scan),
        "disclaimer": queries.DISCLAIMER,
        "paths": [queries.path_detail(db, scan, p.key) for p in paths],
        "choke_points": scan.choke_points,
        "findings": [
            {**queries.finding_dict(f), "remediation": CHECKS[f.check_id].remediation if f.check_id in CHECKS else ""} for f in failing
        ],
        "undetermined": [queries.finding_dict(f) for f in unknown],
        "external_findings": [queries.external_dict(e) for e in imported],
        "blocked_steps": queries.blocked(db, scan),
        "coverage_gaps": queries.gaps(db, scan),
        "not_evaluated": [{"permissions": p, "reason": r} for p, r in NOT_COVERED] if scan.provider == "aws" else [],
        "remediation": [queries.remediation_dict(r) for r in remediation],
    }  # fmt: skip


def html(db: Session, scan: m.Scan) -> str:
    return _environment.get_template("report.html").render(
        report=build(db, scan), max_paths=MAX_PATHS, limits=LIMITS
    )


def safe_cell(value: Any) -> Any:
    """Spreadsheets run cells that start like a formula; a leading quote makes them text."""
    if isinstance(value, str) and value.lstrip(" \u00a0")[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + value
    return value


def _csv(columns: tuple[str, ...], rows: Iterable[dict[str, Any]]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([safe_cell(row[c]) for c in columns])
    return out.getvalue()


def as_csv(db: Session, scan: m.Scan, kind: str) -> str:
    data = "synthetic" if scan.synthetic else scan.source
    columns: tuple[str, ...]
    if kind == "paths":
        columns = (
            "key",
            "title",
            "risk",
            "severity",
            "assurance",
            "steps",
            "start_condition",
            "impact",
            "data",
        )
        rows = [{**queries.path_brief(p), "data": data} for p in db.scalars(queries.paths_query(scan))]
    elif kind == "findings":
        columns = (
            "check_id",
            "title",
            "asset_id",
            "account_id",
            "region",
            "status",
            "severity",
            "risk",
            "message",
            "data",
        )
        rows = [{**queries.finding_dict(f), "data": data} for f in db.scalars(queries.findings_query(scan))]
    else:
        columns = (
            "asset_id", "type", "name", "account_id", "region", "risk", "severity", "sensitivity", "environment", "path_count", "data",
        )  # fmt: skip
        rows = [{**queries.asset_dict(a), "data": data} for a in db.scalars(queries.assets_query(scan))]
    return _csv(columns, rows)
