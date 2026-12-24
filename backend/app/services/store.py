"""Snapshots and analysis results in the database."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import asdict
from typing import Any

from sqlalchemy import delete, insert, select, update
from sqlalchemy.orm import Session

from analyzers.model import Account, Asset, CoverageGap, Snapshot
from analyzers.sensitivity import Override
from attack_paths.analysis import RiskContext
from attack_paths.assessment import Assessment
from attack_paths.chokepoints import ChokePoint, ChokePointReport
from backend.app import models as m
from backend.app.errors import NotFound

CHUNK = 400


def chunks[T](items: Sequence[T], size: int = CHUNK) -> Iterator[Sequence[T]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def scope_of(snapshot: Snapshot) -> str:
    """Scans of the same accounts are comparable; demo data never mixes with real data."""
    parts = [snapshot.provider, str(snapshot.synthetic), *sorted(a.id for a in snapshot.accounts)]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def finding_fingerprint(check_id: str, asset_id: str, region: str) -> str:
    return hashlib.sha256("\x1f".join((check_id, asset_id, region)).encode()).hexdigest()[:32]


def _digest(asset: Asset) -> str:
    content = asset.model_dump(include={"name", "account_id", "region", "tags", "config", "unknown"})
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()


def save_snapshot(db: Session, scan: m.Scan, snapshot: Snapshot) -> None:
    scan.provider, scan.synthetic = snapshot.provider, snapshot.synthetic
    scan.scope, scan.collected_at = scope_of(snapshot), snapshot.collected_at
    scan.description, scan.regions = snapshot.description, list(snapshot.regions)
    scan.accounts = [a.model_dump(mode="json") for a in snapshot.accounts]
    db.add_all(m.CoverageGapRow(scan_id=scan.id, **g.model_dump()) for g in snapshot.gaps)

    known: dict[str, int] = {}
    for ids in chunks([a.id for a in snapshot.assets]):
        rows = db.execute(select(m.AssetRow.asset_id, m.AssetRow.id).where(m.AssetRow.asset_id.in_(ids)))
        known.update((row.asset_id, row.id) for row in rows)
    fresh = [a for a in snapshot.assets if a.id not in known]
    for part in chunks(fresh):
        created = [m.AssetRow(asset_id=a.id, provider=snapshot.provider, type=a.type) for a in part]
        db.add_all(created)
        db.flush()
        known.update({row.asset_id: row.id for row in created})
    for offset, part in enumerate(chunks(snapshot.assets)):
        digests = {a.id: _digest(a) for a in part}
        query = select(m.AssetVersion.asset_pk, m.AssetVersion.digest, m.AssetVersion.id)
        stored = db.execute(query.where(m.AssetVersion.asset_pk.in_([known[a.id] for a in part])))
        versions = {(pk, digest): key for pk, digest, key in stored}
        missing = [a for a in part if (known[a.id], digests[a.id]) not in versions]
        added = [
            m.AssetVersion(
                asset_pk=known[a.id], digest=digests[a.id], name=a.name[:512], account_id=a.account_id,
                region=a.region, tags=a.tags, config=a.config, unknown=a.unknown,
            )
            for a in missing
        ]  # fmt: skip
        db.add_all(added)
        db.flush()
        versions.update({(v.asset_pk, v.digest): v.id for v in added})
        db.execute(
            insert(m.ScanAsset),
            [
                {"scan_id": scan.id, "version_id": versions[known[a.id], digests[a.id]], "position": offset * CHUNK + i}
                for i, a in enumerate(part)
            ],
        )  # fmt: skip


def load_snapshot(db: Session, scan: m.Scan) -> Snapshot:
    assert scan.collected_at is not None
    rows = db.scalars(
        select(m.ScanAsset).where(m.ScanAsset.scan_id == scan.id).order_by(m.ScanAsset.position)
    )
    assets = [
        Asset(
            id=v.asset.asset_id, type=v.asset.type, account_id=v.account_id, region=v.region, name=v.name,
            tags=v.tags, config=v.config, unknown=v.unknown,
        )
        for v in (row.version for row in rows)
    ]  # fmt: skip
    gap_rows = db.scalars(
        select(m.CoverageGapRow).where(m.CoverageGapRow.scan_id == scan.id).order_by(m.CoverageGapRow.id)
    )
    gaps = [CoverageGap(**{name: getattr(g, name) for name in CoverageGap.model_fields}) for g in gap_rows]
    return Snapshot(
        provider=scan.provider,
        collected_at=scan.collected_at,
        source=scan.source,
        synthetic=scan.synthetic,
        description=scan.description,
        regions=scan.regions,
        accounts=[Account.model_validate(a) for a in scan.accounts],
        assets=assets,
        gaps=gaps,
    )


RESULTS = (m.AttackPathRow, m.RiskScoreRow, m.FindingRow, m.GraphEdgeRow, m.GraphNodeRow, m.BlockedStepRow)


def _insert(db: Session, model: type[m.Base], rows: Iterable[dict[str, Any]]) -> None:
    for part in chunks(list(rows)):
        db.execute(insert(model), part)


def save_assessment(db: Session, scan: m.Scan, assessment: Assessment) -> None:
    """Replace the scan's results by those of ``assessment``."""
    analysis, graph, sid = assessment.analysis, assessment.analysis.graph, scan.id
    for model in RESULTS:
        db.execute(delete(model).where(model.scan_id == sid))

    _insert(db, m.GraphNodeRow, (
        {"scan_id": sid, "node_id": n.id, "type": n.type.value, "label": n.label[:512], "account_id": n.account_id,
         "region": n.region, "asset_id": n.asset_id, "attributes": n.attributes}
        for n in graph.nodes.values()))  # fmt: skip
    columns = ("source", "target", "type", "assurance", "technique", "summary", "traversable")
    _insert(db, m.GraphEdgeRow, (
        {"scan_id": sid, "edge_id": d["id"], **{c: d[c] for c in columns},
         "detail": {k: v for k, v in d.items() if k not in columns and k != "id"}}
        for d in (e.to_dict() for e in graph.edges.values())))  # fmt: skip
    _insert(db, m.BlockedStepRow, ({"scan_id": sid, **b.to_dict()} for b in graph.blocked))

    scores: list[dict[str, Any]] = []

    def score(kind: str, subject: str, risk: Any) -> None:
        data = risk.to_dict()
        scores.append({"scan_id": sid, "subject_type": kind, "subject": subject, **data})

    for path in analysis.paths:
        steps = [
            m.PathStepRow(position=i, edge_id=s.edge.id, alternatives=[e.id for e in s.alternatives])
            for i, s in enumerate(path.path.steps, start=1)
        ]
        db.add(
            m.AttackPathRow(
                scan_id=sid, key=path.path.key, title=path.title, start_node=path.path.start, target_node=path.path.target,
                assurance=path.path.assurance.name, risk=path.risk.score, severity=path.risk.severity,
                start_condition=path.start_condition, impact=path.impact, affected=list(path.affected), steps=steps,
            )
        )  # fmt: skip
        score("path", path.path.key, path.risk)

    findings: list[dict[str, Any]] = []
    for item in assessment.findings:
        r = item.result
        fingerprint = finding_fingerprint(r.check_id, r.asset_id, r.region)
        findings.append(
            {"scan_id": sid, "fingerprint": fingerprint, "check_id": r.check_id, "asset_id": r.asset_id,
             "account_id": r.account_id, "region": r.region, "status": r.status.value, "severity": r.severity,
             "risk": item.risk.score if item.risk else 0, "message": r.message, "evidence": r.evidence}
        )  # fmt: skip
        if item.risk:
            score("finding", fingerprint, item.risk)
    unique = {(f["fingerprint"], f["message"]): f for f in findings}  # several gaps can say the same
    _insert(db, m.FindingRow, unique.values())

    rows = db.scalars(select(m.ScanAsset).where(m.ScanAsset.scan_id == sid))
    for row in rows:
        asset_id = row.version.asset.asset_id
        risk, info = assessment.asset_risk[asset_id], assessment.classifications[asset_id]
        row.risk, row.severity = risk.score, risk.severity
        row.sensitivity, row.sensitivity_source, row.environment = (
            info.sensitivity,
            info.source[:200],
            info.environment,
        )
        row.path_count = assessment.on_paths.get(asset_id, 0)
        score("asset", asset_id, risk)
    _insert(db, m.RiskScoreRow, {(s["subject_type"], s["subject"]): s for s in scores}.values())
    scan.summary = _summary(assessment)
    scan.risk_context = _context_dict(assessment.context)


def _context_dict(context: RiskContext) -> dict[str, Any]:
    return {
        "overrides": {k: asdict(v) for k, v in context.overrides.items()},
        "weaknesses": {k: list(v) for k, v in context.weaknesses.items()},
        "confirmed_controls": sorted(list(c) for c in context.confirmed_controls),
    }


def load_context(scan: m.Scan) -> RiskContext:
    data = scan.risk_context
    return RiskContext(
        overrides={k: Override(**v) for k, v in data["overrides"].items()},
        weaknesses=data["weaknesses"],
        confirmed_controls=frozenset((a, c) for a, c in data["confirmed_controls"]),
    )


def _summary(assessment: Assessment) -> dict[str, Any]:
    analysis, snapshot = assessment.analysis, assessment.analysis.snapshot
    results = [f.result for f in assessment.findings]
    return {
        "assets": len(snapshot.assets),
        "assets_by_type": dict(Counter(a.type for a in snapshot.assets).most_common()),
        "gaps": len(snapshot.gaps),
        "findings": dict(Counter(r.status.value for r in results)),
        "failing_by_severity": dict(Counter(r.severity for r in results if r.status.value == "fail")),
        "paths": len(analysis.paths),
        "paths_by_severity": dict(Counter(p.risk.severity for p in analysis.paths)),
        "paths_by_assurance": dict(Counter(p.path.assurance.name for p in analysis.paths)),
        "total_path_risk": analysis.total_risk,
        "implied_paths": len(analysis.implied),
        "blocked_by": dict(Counter(b.control for b in analysis.graph.blocked)),
        "nodes": len(analysis.graph.nodes),
        "edges": len(analysis.graph.edges),
        "search": {
            "complete": analysis.search.complete,
            "limits_hit": sorted(analysis.search.limits_hit),
            "truncated_pairs": len(analysis.search.truncated),
        },
    }


def _point(point: ChokePoint) -> dict[str, Any]:
    return {
        "fixes": [f.to_dict() for f in point.fixes],
        "broken_paths": list(point.broken_paths),
        "edges_removed": len(point.edges),
        "remaining_paths": point.remaining_paths,
        "closed_pairs": point.closed_pairs,
        "risk_before": point.risk_before,
        "risk_after": point.risk_after,
        "risk_removed": point.risk_removed,
        "estimate_held": point.estimate_held,
    }


def choke_points_dict(report: ChokePointReport) -> dict[str, Any]:
    return {
        "ranked": [_point(p) for p in report.ranked],
        "plan": [_point(p) for p in report.plan],
        "candidates": report.candidates,
        "verified": report.verified,
        "complete": report.complete,
    }


def latest_scan(db: Session, scope: str | None = None) -> m.Scan | None:
    """The newest usable scan by collection time, over all scopes or within one."""
    query = select(m.Scan).where(m.Scan.status == "completed", m.Scan.analysis_version > 0)
    if scope:
        query = query.where(m.Scan.scope == scope)
    return db.scalar(query.order_by(m.Scan.collected_at.desc(), m.Scan.id.desc()).limit(1))


def previous_scan(db: Session, scan: m.Scan) -> m.Scan | None:
    query = select(m.Scan).where(
        m.Scan.status == "completed", m.Scan.analysis_version > 0, m.Scan.scope == scan.scope, m.Scan.id != scan.id,
        m.Scan.collected_at <= scan.collected_at,
    )  # fmt: skip
    return db.scalar(query.order_by(m.Scan.collected_at.desc(), m.Scan.id.desc()).limit(1))


def require_scan(db: Session, scan: m.Scan) -> None:
    """Raise if the scan was deleted after ``scan`` was loaded."""
    found = select(m.Scan.id).where(m.Scan.id == scan.id, m.Scan.created_at == scan.created_at)
    if db.scalar(found) is None:
        raise NotFound("The scan was deleted in the meantime.")


def delete_scan(db: Session, scan: m.Scan) -> None:
    """Remove a scan and the asset versions that no other scan uses."""
    # SQLite may give the number to the next scan, which has to count as newer than this one.
    item = m.RemediationItem
    db.execute(update(item).where(item.seen_scan_id == scan.id).values(seen_scan_id=scan.id - 1))
    db.delete(scan)
    db.flush()
    used = select(m.ScanAsset.version_id)
    db.execute(
        delete(m.AssetVersion)
        .where(m.AssetVersion.id.not_in(used))
        .execution_options(synchronize_session=False)
    )
    kept = select(m.AssetVersion.asset_pk)
    db.execute(
        delete(m.AssetRow).where(m.AssetRow.id.not_in(kept)).execution_options(synchronize_session=False)
    )
