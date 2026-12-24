"""Read models: filtered lists and details, as the API and the reports show them."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sqlalchemy import ColumnElement, Select, func, or_, select
from sqlalchemy.orm import Session

from analyzers.checks import CHECKS
from attack_paths.analysis import DISCLAIMER
from backend.app import models as m
from backend.app.errors import NotFound
from backend.app.services.store import previous_scan

CONTROLS = {
    "scp": "Service control policy",
    "rcp": "Resource control policy",
    "boundary": "Permissions boundary",
    "explicit_deny": "Explicit deny",
    "nacl": "Network ACL",
    "imds": "Instance metadata service off",
    "kms": "KMS key policy",
    "public_access_block": "S3 Block Public Access",
}


def like(text: str) -> str:
    """A pattern that matches ``text`` literally, for use with ``escape="\\\\"``."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def contains(text: str, *columns: Any) -> ColumnElement[bool]:
    return or_(*(c.ilike(like(text), escape="\\") for c in columns))


def page(db: Session, query: Select[Any], limit: int, offset: int) -> tuple[Sequence[Any], int]:
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
    return db.scalars(query.limit(limit).offset(offset)).all(), total


# -- scans --------------------------------------------------------------------------


def scan_dict(scan: m.Scan) -> dict[str, Any]:
    names = (
        "id", "status", "analysis_status", "analysis_version", "label", "source", "provider", "synthetic", "scope",
        "requested_by", "created_at", "started_at", "finished_at", "collected_at", "progress", "error", "description",
        "regions", "summary",
    )  # fmt: skip
    accounts = [{k: a[k] for k in ("id", "name", "org_state", "org_id")} for a in scan.accounts]
    return {**{n: getattr(scan, n) for n in names}, "accounts": accounts}


def gap_dict(gap: m.CoverageGapRow) -> dict[str, Any]:
    names = (
        "account_id",
        "region",
        "service",
        "operation",
        "code",
        "message",
        "asset_types",
        "asset_id",
        "field",
    )
    return {n: getattr(gap, n) for n in names}


def gaps(db: Session, scan: m.Scan) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(m.CoverageGapRow).where(m.CoverageGapRow.scan_id == scan.id).order_by(m.CoverageGapRow.id)
    )
    return [gap_dict(g) for g in rows]


def risk_factors(db: Session, scan_id: int, kind: str, subject: str) -> dict[str, Any] | None:
    r = m.RiskScoreRow
    row = db.scalar(select(r).where(r.scan_id == scan_id, r.subject_type == kind, r.subject == subject))
    return {"score": row.score, "severity": row.severity, "factors": row.factors} if row else None


# -- assets -------------------------------------------------------------------------


def asset_dict(row: m.ScanAsset) -> dict[str, Any]:
    version, asset = row.version, row.version.asset
    return {
        "asset_id": asset.asset_id,
        "type": asset.type,
        "name": version.name,
        "account_id": version.account_id,
        "region": version.region,
        "tags": version.tags,
        "risk": row.risk,
        "severity": row.severity,
        "sensitivity": row.sensitivity,
        "sensitivity_source": row.sensitivity_source,
        "environment": row.environment,
        "path_count": row.path_count,
        "unknown_fields": sorted(version.unknown),
    }


def assets_query(
    scan: m.Scan, text: str = "", asset_type: str = "", account_id: str = ""
) -> Select[m.ScanAsset]:
    query = (
        select(m.ScanAsset)
        .join(m.AssetVersion, m.ScanAsset.version_id == m.AssetVersion.id)
        .join(m.AssetRow, m.AssetVersion.asset_pk == m.AssetRow.id)
        .where(m.ScanAsset.scan_id == scan.id)
    )
    if text:
        query = query.where(contains(text, m.AssetVersion.name, m.AssetRow.asset_id))
    if asset_type:
        query = query.where(m.AssetRow.type == asset_type)
    if account_id:
        query = query.where(m.AssetVersion.account_id == account_id)
    return query.order_by(m.ScanAsset.risk.desc(), m.AssetRow.type, m.AssetVersion.name, m.ScanAsset.id)


def scan_asset(db: Session, scan: m.Scan, asset_id: str) -> m.ScanAsset:
    row = db.scalar(assets_query(scan).where(m.AssetRow.asset_id == asset_id))
    if row is None:
        raise NotFound("The scan has no such resource.")
    return row


def asset_detail(db: Session, scan: m.Scan, asset_id: str) -> dict[str, Any]:
    row = scan_asset(db, scan, asset_id)
    override = db.get(m.AssetOverride, asset_id)
    external = db.scalars(select(m.ExternalFindingRow).where(m.ExternalFindingRow.asset_id == asset_id)).all()
    paths = db.scalars(paths_query(scan, asset_id=asset_id).limit(50)).all()
    seen = db.execute(
        select(m.Scan.id, m.Scan.label, m.Scan.collected_at, m.ScanAsset.version_id)
        .join(m.ScanAsset, m.ScanAsset.scan_id == m.Scan.id)
        .join(m.AssetVersion, m.ScanAsset.version_id == m.AssetVersion.id)
        .where(m.AssetVersion.asset_pk == row.version.asset_pk, m.Scan.scope == scan.scope)
        .order_by(m.Scan.collected_at)
    ).all()
    findings = db.scalars(findings_query(scan, asset_id=asset_id)).all()
    return {
        **asset_dict(row),
        "config": row.version.config,
        "unknown": row.version.unknown,
        "risk_breakdown": risk_factors(db, scan.id, "asset", asset_id),
        "override": None if override is None else override_dict(override),
        "findings": [finding_dict(f) for f in findings],
        "external_findings": [external_dict(e) for e in external],
        "paths": [path_brief(p) for p in paths],
        "versions": [
            {"scan_id": s, "label": label, "collected_at": at, "version": version}
            for s, label, at, version in seen
        ],
    }


def override_dict(row: m.AssetOverride) -> dict[str, Any]:
    return {
        n: getattr(row, n)
        for n in ("asset_id", "sensitivity", "criticality", "note", "updated_by", "updated_at")
    }


# -- findings -----------------------------------------------------------------------


def finding_dict(row: m.FindingRow) -> dict[str, Any]:
    names = (
        "fingerprint",
        "check_id",
        "asset_id",
        "account_id",
        "region",
        "status",
        "severity",
        "risk",
        "message",
    )
    return {
        **{n: getattr(row, n) for n in names},
        "title": CHECKS[row.check_id].title if row.check_id in CHECKS else row.check_id,
    }


def findings_query(
    scan: m.Scan, *, status: str = "", severity: str = "", check_id: str = "", account_id: str = "", asset_id: str = "", text: str = ""
) -> Select[m.FindingRow]:  # fmt: skip
    f = m.FindingRow
    query = select(f).where(f.scan_id == scan.id)
    for column, value in ((f.status, status), (f.severity, severity), (f.check_id, check_id), (f.account_id, account_id),
                          (f.asset_id, asset_id)):  # fmt: skip
        if value:
            query = query.where(column == value)
    if text:
        titles = [c.id for c in CHECKS.values() if text.lower() in c.title.lower()]
        query = query.where(or_(contains(text, f.message, f.asset_id, f.check_id), f.check_id.in_(titles)))
    return query.order_by(f.risk.desc(), f.check_id, f.asset_id, f.id)


def finding_detail(db: Session, scan: m.Scan, fingerprint: str) -> dict[str, Any]:
    f = m.FindingRow
    row = db.scalar(select(f).where(f.scan_id == scan.id, f.fingerprint == fingerprint).limit(1))
    if row is None:
        raise NotFound("The scan has no such finding.")
    check = CHECKS.get(row.check_id)
    e = m.ExternalFindingRow
    external = db.scalars(select(e).where(e.native_check == row.check_id, e.asset_id == row.asset_id)).all()
    item = remediation_for(db, scan, "finding", fingerprint)
    return {
        **finding_dict(row),
        "evidence": row.evidence,
        "check": check.to_dict() if check else None,
        "risk_breakdown": risk_factors(db, scan.id, "finding", fingerprint),
        "external_findings": [external_dict(x) for x in external],
        "remediation_id": item.id if item else None,
    }


EXTERNAL_COLUMNS = (
    "id", "source", "source_version", "check_id", "title", "status", "severity", "account_id", "region", "resource_id",
    "resource_type", "message", "remediation", "reference", "observed_at", "muted", "synthetic", "imported_at",
    "imported_by", "scan_id", "asset_id", "native_check", "relation", "raises_risk",
)  # fmt: skip


def external_dict(row: m.ExternalFindingRow) -> dict[str, Any]:
    return {n: getattr(row, n) for n in EXTERNAL_COLUMNS}


# -- paths --------------------------------------------------------------------------


def path_brief(row: m.AttackPathRow) -> dict[str, Any]:
    names = (
        "key",
        "title",
        "start_node",
        "target_node",
        "assurance",
        "risk",
        "severity",
        "start_condition",
        "impact",
        "affected",
    )
    return {**{n: getattr(row, n) for n in names}, "steps": len(row.steps)}


def paths_query(
    scan: m.Scan, *, severity: str = "", assurance: str = "", start: str = "", target: str = "", asset_id: str = "", text: str = ""
) -> Select[m.AttackPathRow]:  # fmt: skip
    p, e, s, n = m.AttackPathRow, m.GraphEdgeRow, m.PathStepRow, m.GraphNodeRow
    query = select(p).where(p.scan_id == scan.id)
    for column, value in (
        (p.severity, severity),
        (p.assurance, assurance),
        (p.start_node, start),
        (p.target_node, target),
    ):
        if value:
            query = query.where(column == value)
    if asset_id:
        nodes = select(n.node_id).where(n.scan_id == scan.id, n.asset_id == asset_id)
        touching = (
            select(s.path_id)
            .join(e, e.edge_id == s.edge_id)
            .where(e.scan_id == scan.id, or_(e.source.in_(nodes), e.target.in_(nodes)))
        )
        query = query.where(p.id.in_(touching))
    if text:
        query = query.where(contains(text, p.title, p.impact))
    return query.order_by(p.risk.desc(), p.key)


def node_dict(row: m.GraphNodeRow) -> dict[str, Any]:
    out = {n: getattr(row, n) for n in ("type", "label", "account_id", "region", "asset_id", "attributes")}
    return {"id": row.node_id, **out}


def edge_dict(row: m.GraphEdgeRow) -> dict[str, Any]:
    names = ("source", "target", "type", "assurance", "technique", "summary", "traversable")
    return {"id": row.edge_id, **{n: getattr(row, n) for n in names}, **row.detail}


def _edges(db: Session, scan: m.Scan, ids: set[str]) -> dict[str, dict[str, Any]]:
    e = m.GraphEdgeRow
    return {
        r.edge_id: edge_dict(r) for r in db.scalars(select(e).where(e.scan_id == scan.id, e.edge_id.in_(ids)))
    }


def _nodes(db: Session, scan: m.Scan, ids: set[str]) -> dict[str, dict[str, Any]]:
    n = m.GraphNodeRow
    return {
        r.node_id: node_dict(r) for r in db.scalars(select(n).where(n.scan_id == scan.id, n.node_id.in_(ids)))
    }


def path_detail(db: Session, scan: m.Scan, key: str) -> dict[str, Any]:
    row = db.scalar(
        select(m.AttackPathRow).where(m.AttackPathRow.scan_id == scan.id, m.AttackPathRow.key == key)
    )
    if row is None:
        raise NotFound("The scan has no such attack path.")
    edges = _edges(db, scan, {i for s in row.steps for i in (s.edge_id, *s.alternatives)})
    nodes = _nodes(db, scan, {e[side] for e in edges.values() for side in ("source", "target")})
    steps: list[dict[str, Any]] = []
    for step in row.steps:
        edge = edges[step.edge_id]
        steps.append(
            {
                "position": step.position,
                "edge": edge,
                "source": nodes[edge["source"]],
                "target": nodes[edge["target"]],
                "alternatives": [edges[i] for i in step.alternatives],
            }
        )
    fixes = {f["id"]: f for s in steps for f in s["edge"]["fixes"]}
    item = remediation_for(db, scan, "path", key)
    return {
        **path_brief(row),
        "steps": steps,
        "permissions": list(dict.fromkeys(p for s in steps for p in s["edge"]["permissions"])),
        "conditions": list(dict.fromkeys(c for s in steps for c in s["edge"]["conditions"])),
        "prerequisites": list(dict.fromkeys(c for s in steps for c in s["edge"]["prerequisites"])),
        "fixes": list(fixes.values()),
        "risk_breakdown": risk_factors(db, scan.id, "path", key),
        "remediation_id": item.id if item else None,
        "disclaimer": DISCLAIMER,
    }


def path_graph(db: Session, scan: m.Scan, query: Select[m.AttackPathRow], limit: int) -> dict[str, Any]:
    """The union of the selected paths, ready to be drawn."""
    rows, total = page(db, query, limit, 0)
    edges = _edges(db, scan, {s.edge_id for r in rows for s in r.steps})
    used: dict[str, list[str]] = {}
    for row in rows:
        for step in row.steps:
            used.setdefault(step.edge_id, []).append(row.key)
    nodes = _nodes(db, scan, {e[side] for e in edges.values() for side in ("source", "target")})
    names = ("id", "source", "target", "type", "assurance", "summary", "technique")
    return {
        "nodes": list(nodes.values()),
        "edges": [{**{n: edges[i][n] for n in names}, "paths": keys} for i, keys in used.items()],
        "paths": [{**path_brief(r), "edges": [s.edge_id for s in r.steps]} for r in rows],
        "total_paths": total,
    }


def blocked(db: Session, scan: m.Scan) -> list[dict[str, Any]]:
    b, n = m.BlockedStepRow, m.GraphNodeRow
    rows = list(db.scalars(select(b).where(b.scan_id == scan.id).order_by(b.control, b.id)))
    labels = dict(db.execute(select(n.node_id, n.label).where(n.scan_id == scan.id)).all())
    return [
        {
            "source": r.source, "source_label": labels.get(r.source, r.source), "target": r.target,
            "target_label": labels.get(r.target, r.target), "type": r.type, "control": r.control,
            "control_label": CONTROLS.get(r.control, r.control.replace("_", " ")), "reason": r.reason,
        }
        for r in rows
    ]  # fmt: skip


# -- remediation --------------------------------------------------------------------


def remediation_for(db: Session, scan: m.Scan, kind: str, key: str) -> m.RemediationItem | None:
    r = m.RemediationItem
    return db.scalar(select(r).where(r.scope == scan.scope, r.kind == kind, r.key == key))


def remediation_dict(row: m.RemediationItem, events: bool = False) -> dict[str, Any]:
    names = (
        "id", "scope", "kind", "key", "title", "severity", "risk", "status", "assignee", "accepted_until", "confirmed_scan_id",
        "confirmed_at", "created_by", "created_at", "updated_at",
    )  # fmt: skip
    out = {n: getattr(row, n) for n in names}
    out["awaiting_confirmation"] = row.status == "fixed" and row.confirmed_scan_id is None
    out["acceptance_expired"] = bool(
        row.status == "accepted_risk" and row.accepted_until and row.accepted_until < m.utcnow()
    )
    if events:
        out["events"] = [
            {"at": e.at, "actor": e.actor, "status": e.status, "note": e.note} for e in row.events
        ]
    return out


# -- overview -----------------------------------------------------------------------


def trend(db: Session, scan: m.Scan) -> list[dict[str, Any]]:
    s = m.Scan
    query = select(s).where(s.scope == scan.scope, s.status == "completed", s.analysis_version > 0)
    return [
        {
            "scan_id": x.id, "label": x.label, "collected_at": x.collected_at, "path_risk": x.summary["total_path_risk"],
            "paths": x.summary["paths"], "failing": x.summary["findings"].get("fail", 0), "assets": x.summary["assets"],
            "gaps": x.summary["gaps"],
        }
        for x in db.scalars(query.order_by(s.collected_at, s.id))
    ]  # fmt: skip


def overview(db: Session, scan: m.Scan) -> dict[str, Any]:
    r = m.RemediationItem
    tracked = dict(
        db.execute(select(r.status, func.count(r.id)).where(r.scope == scan.scope).group_by(r.status))
        .tuples()
        .all()
    )
    before = previous_scan(db, scan)
    ranked = scan.choke_points.get("ranked", [])
    return {
        "scan": scan_dict(scan),
        "top_paths": [path_brief(p) for p in db.scalars(paths_query(scan).limit(5))],
        "top_assets": [asset_dict(a) for a in db.scalars(assets_query(scan).limit(8))],
        "top_findings": [finding_dict(f) for f in db.scalars(findings_query(scan, status="fail").limit(5))],
        "best_fix": ranked[0] if ranked else None,
        "remediation": tracked,
        "previous_scan_id": before.id if before else None,
        "trend": trend(db, scan),
        "disclaimer": DISCLAIMER,
    }
