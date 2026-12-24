"""What changed between two scans of the same accounts."""

from __future__ import annotations

from itertools import pairwise
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from analyzers.checks import CHECKS
from backend.app import models as m

PERMISSION_FIELDS = frozenset(
    {
        "trust_policy", "inline_policies", "attached_policies", "boundary", "groups", "document", "policy", "acl_grants",
        "public_access_block", "s3_public_access_block", "role_arn", "instance_profile_arn", "bindings", "owners",
    }
)  # fmt: skip
# Fields that change through normal use and say nothing about configuration.
USAGE_FIELDS = frozenset({"last_used_at", "last_accessed", "last_accessed_at"})


def _stable(config: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in config.items() if k not in USAGE_FIELDS}
    if isinstance(out.get("access_keys"), list):
        out["access_keys"] = [
            {k: v for k, v in key.items() if k != "last_used_at"} for key in out["access_keys"]
        ]
    return out


def _brief(version: m.AssetVersion) -> dict[str, Any]:
    asset = version.asset
    return {
        "asset_id": asset.asset_id,
        "type": asset.type,
        "name": version.name,
        "account_id": version.account_id,
    }


def _assets(db: Session, before: int, after: int) -> dict[str, Any]:
    def versions(scan_id: int) -> dict[int, int]:
        query = select(m.AssetVersion.asset_pk, m.AssetVersion.id).join(
            m.ScanAsset, m.ScanAsset.version_id == m.AssetVersion.id
        )
        return dict(db.execute(query.where(m.ScanAsset.scan_id == scan_id)).all())

    old, new = versions(before), versions(after)
    changed = []
    for pk in sorted(old.keys() & new.keys()):
        if old[pk] == new[pk]:
            continue
        a, b = db.get_one(m.AssetVersion, old[pk]), db.get_one(m.AssetVersion, new[pk])
        left, right = _stable(a.config), _stable(b.config)
        fields = [
            {"field": k, "before": left.get(k), "after": right.get(k), "permission": k in PERMISSION_FIELDS}
            for k in sorted(left.keys() | right.keys())
            if left.get(k) != right.get(k)
        ]
        if a.tags != b.tags:
            fields.append({"field": "tags", "before": a.tags, "after": b.tags, "permission": False})
        if a.unknown != b.unknown:
            fields.append(
                {"field": "unreadable", "before": a.unknown, "after": b.unknown, "permission": False}
            )
        if fields:
            changed.append({**_brief(b), "fields": fields})
    return {
        "added": [_brief(db.get_one(m.AssetVersion, new[pk])) for pk in sorted(new.keys() - old.keys())],
        "removed": [_brief(db.get_one(m.AssetVersion, old[pk])) for pk in sorted(old.keys() - new.keys())],
        "changed": changed,
    }


def _finding(row: m.FindingRow, **extra: Any) -> dict[str, Any]:
    columns = ("fingerprint", "check_id", "asset_id", "severity", "risk", "message")
    title = CHECKS[row.check_id].title if row.check_id in CHECKS else row.check_id
    return {**{c: getattr(row, c) for c in columns}, "title": title, **extra}


def _findings(db: Session, before: int, after: int) -> dict[str, Any]:
    def rows(scan_id: int) -> dict[str, m.FindingRow]:
        return {
            r.fingerprint: r for r in db.scalars(select(m.FindingRow).where(m.FindingRow.scan_id == scan_id))
        }

    old, new = rows(before), rows(after)
    failed = {k for k, r in old.items() if r.status == "fail"}
    fails = {k for k, r in new.items() if r.status == "fail"}
    out: dict[str, list[dict[str, Any]]] = {"new": [], "resolved": [], "undetermined": []}
    out["new"] = [_finding(new[k]) for k in fails - failed]
    for key in failed - fails:
        now = new.get(key)
        if now is not None and now.status == "unknown":
            out["undetermined"].append(_finding(old[key], now=now.message))
        else:
            out["resolved"].append(
                _finding(old[key], now=now.message if now else "the resource is no longer listed")
            )
    for items in out.values():
        items.sort(key=lambda f: (-f["risk"], f["check_id"], f["asset_id"]))
    return out


def _paths(db: Session, before: int, after: int) -> dict[str, Any]:
    def rows(scan_id: int) -> dict[str, m.AttackPathRow]:
        return {
            r.key: r for r in db.scalars(select(m.AttackPathRow).where(m.AttackPathRow.scan_id == scan_id))
        }

    def edges(scan_id: int) -> dict[tuple[str, str], str]:
        g = m.GraphEdgeRow
        found = db.execute(
            select(g.source, g.target, g.summary).where(g.scan_id == scan_id, g.traversable.is_(True))
        )
        return {(s, t): text for s, t, text in found}

    old, new = rows(before), rows(after)
    old_edges, new_edges = edges(before), edges(after)

    def brief(
        row: m.AttackPathRow, here: dict[tuple[str, str], str], there: dict[tuple[str, str], str]
    ) -> dict[str, Any]:
        """``steps`` names the steps that exist only on this side: the reason for the change."""
        nodes = [row.start_node]
        lookup = {e.edge_id: e.target for e in db.scalars(
            select(m.GraphEdgeRow).where(m.GraphEdgeRow.scan_id == row.scan_id,
                                         m.GraphEdgeRow.edge_id.in_([s.edge_id for s in row.steps])))}  # fmt: skip
        nodes += [lookup[s.edge_id] for s in row.steps]
        hops = list(pairwise(nodes))
        return {
            "key": row.key, "title": row.title, "risk": row.risk, "severity": row.severity, "assurance": row.assurance,
            "steps": [here.get(h, "") for h in hops if h not in there],
        }  # fmt: skip

    def ordered(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(items, key=lambda p: (-p["risk"], p["key"]))

    rescored = [
        {"key": k, "title": new[k].title, "before": old[k].risk, "after": new[k].risk}
        for k in sorted(old.keys() & new.keys())
        if old[k].risk != new[k].risk
    ]
    return {
        "new": ordered([brief(new[k], new_edges, old_edges) for k in new.keys() - old.keys()]),
        "closed": ordered([brief(old[k], old_edges, new_edges) for k in old.keys() - new.keys()]),
        "rescored": rescored,
        "unchanged": len(old.keys() & new.keys()) - len(rescored),
    }


def _gaps(db: Session, before: int, after: int) -> dict[str, Any]:
    g = m.CoverageGapRow

    def rows(scan_id: int) -> dict[tuple[Any, ...], dict[str, Any]]:
        out = {}
        for r in db.scalars(select(g).where(g.scan_id == scan_id)):
            key = (r.account_id, r.region, r.service, r.operation, r.asset_id)
            out[key] = {
                "account_id": r.account_id,
                "region": r.region,
                "service": r.service,
                "operation": r.operation,
                "code": r.code,
            }
        return out

    old, new = rows(before), rows(after)
    return {"new": [new[k] for k in new if k not in old], "closed": [old[k] for k in old if k not in new]}


def diff(db: Session, before: m.Scan, after: m.Scan) -> dict[str, Any]:
    return {
        "before": {"id": before.id, "label": before.label, "collected_at": before.collected_at},
        "after": {"id": after.id, "label": after.label, "collected_at": after.collected_at},
        "assets": _assets(db, before.id, after.id),
        "findings": _findings(db, before.id, after.id),
        "paths": _paths(db, before.id, after.id),
        "gaps": _gaps(db, before.id, after.id),
        "path_risk": {
            "before": before.summary.get("total_path_risk", 0),
            "after": after.summary.get("total_path_risk", 0),
        },
    }
