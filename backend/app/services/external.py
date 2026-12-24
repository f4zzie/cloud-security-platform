"""Imported scanner findings: storage and correlation with the newest scan."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from analyzers.correlation import Correlation
from backend.app import models as m
from backend.app.services import audit
from backend.app.services.store import chunks
from collectors.importers import ExternalFinding


def _account_ids(scan: m.Scan) -> set[str]:
    return {a["id"] for a in scan.accounts}


def newest_per_scope(db: Session) -> list[m.Scan]:
    query = (
        select(m.Scan)
        .where(m.Scan.status == "completed")
        .order_by(m.Scan.collected_at.desc(), m.Scan.id.desc())
    )
    newest: dict[str, m.Scan] = {}
    for scan in db.scalars(query):
        newest.setdefault(scan.scope, scan)
    return list(newest.values())


def is_newest(db: Session, scan: m.Scan) -> bool:
    return any(s.id == scan.id for s in newest_per_scope(db))


def request_analysis(db: Session, accounts: set[str] | None = None) -> int:
    """Mark the newest scan of each affected scope for another analysis."""
    count = 0
    for scan in newest_per_scope(db):
        if accounts is None or accounts & _account_ids(scan):
            scan.analysis_status = "pending"
            count += 1
    return count


def save_import(db: Session, actor: str, findings: Sequence[ExternalFinding]) -> dict[str, Any]:
    """Store a scanner run. It replaces what the same scanner reported before for these accounts
    (Prowler) or for this policy, account and region (Custodian)."""
    accounts = {f.account_id for f in findings}
    demo_only: dict[str, bool] = {}
    for scan in db.scalars(select(m.Scan).where(m.Scan.status == "completed")):
        for account in _account_ids(scan) & accounts:
            demo_only[account] = demo_only.get(account, True) and scan.synthetic
    row = m.ExternalFindingRow
    for source, check, account, region in {
        (f.source, f.check_id if f.source == "custodian" else None, f.account_id, f.region if f.source == "custodian" else None)
        for f in findings
    }:  # fmt: skip
        query = delete(row).where(row.source == source, row.account_id == account)
        if check is not None:
            query = query.where(row.check_id == check, row.region == region)
        db.execute(query)
    unique = {f.fingerprint: f for f in findings}
    now = m.utcnow()
    for part in chunks(list(unique.values())):
        db.add_all(
            row(
                **f.to_dict(),
                synthetic=demo_only.get(f.account_id, False),
                imported_by=actor,
                imported_at=now,
            )
            for f in part
        )
        db.flush()
    sources = sorted({f.source for f in findings})
    audit.record(
        db, actor, "import.findings", ",".join(sources), findings=len(unique), accounts=sorted(accounts)[:50]
    )
    return {
        "source": sources[0] if len(sources) == 1 else sources,
        "imported": len(unique),
        "accounts": sorted(accounts),
        "scans_to_reanalyse": request_analysis(db, accounts),
    }


def findings_for(db: Session, scan: m.Scan) -> list[m.ExternalFindingRow]:
    """Imports that apply to a scan. Older scans keep the results they had."""
    if not is_newest(db, scan):
        return []
    row = m.ExternalFindingRow
    return list(db.scalars(select(row).where(row.account_id.in_(_account_ids(scan))).order_by(row.id)))


def save_links(
    db: Session, scan: m.Scan, rows: Sequence[m.ExternalFindingRow], links: Sequence[Correlation]
) -> None:
    """Rows that a newer import replaced meanwhile are left out; that import asked for a new analysis."""
    table = m.ExternalFindingRow
    current = {i for part in chunks([r.id for r in rows]) for i in db.scalars(select(table.id).where(table.id.in_(part)))}  # fmt: skip
    for row, link in zip(rows, links, strict=True):
        if row.id not in current:
            db.expunge(row)
            continue
        row.scan_id = scan.id
        row.asset_id, row.native_check = link.asset_id, link.native_check
        row.relation, row.raises_risk = link.relation, link.raises_risk
