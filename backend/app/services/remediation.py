"""Remediation tracking. People state intentions; only a later scan confirms a fix."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app import models as m
from backend.app.errors import Conflict, Invalid, NotFound
from backend.app.services import audit
from backend.app.services.store import latest_scan, previous_scan

SYSTEM = "system"
STATUSES = ("open", "in_progress", "accepted_risk", "fixed")
MAX_ACCEPTANCE = timedelta(days=366)


def _event(item: m.RemediationItem, actor: str, note: str) -> None:
    item.events.append(m.RemediationEvent(actor=actor, status=item.status, note=note))
    item.updated_at = m.utcnow()


def create(
    db: Session, actor: str, scan: m.Scan, kind: str, key: str, assignee: str, note: str
) -> m.RemediationItem:
    if kind == "path":
        path = db.scalar(
            select(m.AttackPathRow).where(m.AttackPathRow.scan_id == scan.id, m.AttackPathRow.key == key)
        )
        if path is None:
            raise NotFound("The scan has no such attack path.")
        title, severity, risk = path.title, path.severity, path.risk
    else:
        query = select(m.FindingRow).where(m.FindingRow.scan_id == scan.id, m.FindingRow.fingerprint == key)
        finding = db.scalar(query.where(m.FindingRow.status == "fail"))
        if finding is None:
            raise NotFound("The scan has no such failing finding.")
        title, severity, risk = f"{finding.check_id}: {finding.message}", finding.severity, finding.risk
    same = select(m.RemediationItem.id).where(
        m.RemediationItem.scope == scan.scope, m.RemediationItem.kind == kind, m.RemediationItem.key == key
    )
    if db.scalar(same):
        raise Conflict("This is tracked already.")
    newest = latest_scan(db, scan.scope)
    item = m.RemediationItem(
        scope=scan.scope, kind=kind, key=key, title=title, severity=severity, risk=risk, status="open",
        assignee=assignee, created_by=actor, seen_scan_id=newest.id if newest else scan.id,
    )  # fmt: skip
    _event(item, actor, note or "created")
    db.add(item)
    db.flush()
    audit.record(db, actor, "remediation.create", f"{kind}:{key}", item=item.id)
    return item


def update(
    db: Session,
    actor: str,
    item_id: int,
    *,
    status: str | None,
    assignee: str | None,
    accepted_until: datetime | None,
    note: str,
) -> m.RemediationItem:
    item = db.get(m.RemediationItem, item_id)
    if item is None:
        raise NotFound("There is no such remediation item.")
    if status is not None:
        if status == "accepted_risk":
            now = m.utcnow()
            if accepted_until is None:
                raise Invalid("Accepting a risk needs an expiry date.")
            if not now < accepted_until <= now + MAX_ACCEPTANCE:
                raise Invalid("The expiry date must lie in the future, at most one year ahead.")
            if not note.strip():
                raise Invalid("Accepting a risk needs a reason.")
        item.accepted_until = accepted_until if status == "accepted_risk" else None
        item.status = status
        item.confirmed_scan_id = item.confirmed_at = None
        newest = latest_scan(db, item.scope)
        item.seen_scan_id = newest.id if newest else 0
    if assignee is not None:
        item.assignee = assignee
    _event(item, actor, note)
    audit.record(db, actor, "remediation.update", f"{item.kind}:{item.key}", item=item.id, status=item.status)
    return item


def expire_acceptances(db: Session) -> int:
    row = m.RemediationItem
    expired = list(
        db.scalars(select(row).where(row.status == "accepted_risk", row.accepted_until < m.utcnow()))
    )
    for item in expired:
        item.status, item.accepted_until = "open", None
        _event(item, SYSTEM, "the accepted risk expired")
        audit.record(db, SYSTEM, "remediation.expired", f"{item.kind}:{item.key}", item=item.id)
    return len(expired)


def _presence(db: Session, scan: m.Scan, item: m.RemediationItem, comparable: bool) -> bool | None:
    """Is the problem in the scan? None if the scan cannot tell."""
    if item.kind == "path":
        found = select(m.AttackPathRow.id).where(
            m.AttackPathRow.scan_id == scan.id, m.AttackPathRow.key == item.key
        )
        if db.scalar(found):
            return True
        return False if comparable and scan.summary["search"]["complete"] else None
    row = m.FindingRow
    status = db.scalar(select(row.status).where(row.scan_id == scan.id, row.fingerprint == item.key))
    if status is None:  # the asset is gone, unless it merely could not be listed
        return False if comparable else None
    return {"fail": True, "pass": False}.get(status)


def _gaps(db: Session, scan: m.Scan) -> set[tuple[str, str, str, str | None]]:
    g = m.CoverageGapRow
    rows = db.execute(select(g.account_id, g.region, g.operation, g.asset_id).where(g.scan_id == scan.id))
    return {(a, r, o, i) for a, r, o, i in rows}


def reconcile(db: Session, scan: m.Scan) -> None:
    """Compare tracked items with a new scan: confirm fixes, reopen what is still there."""
    newest = latest_scan(db, scan.scope)
    if newest is None or newest.id != scan.id:
        return
    row = m.RemediationItem
    items = list(db.scalars(select(row).where(row.scope == scan.scope, row.seen_scan_id < scan.id)))
    if not items:
        return
    before = previous_scan(db, scan)
    # Something that vanished together with the permission to read it is not fixed.
    comparable = before is not None and _gaps(db, scan) <= _gaps(db, before)
    for item in items:
        present = _presence(db, scan, item, comparable)
        item.seen_scan_id = scan.id
        if present is None:
            _event(item, SYSTEM, f"scan {scan.id} could not tell whether this is fixed")
        elif present and item.status == "fixed":
            item.status, item.confirmed_scan_id, item.confirmed_at = "open", None, None
            _event(item, SYSTEM, f"reopened: still present in scan {scan.id}")
            audit.record(
                db, SYSTEM, "remediation.reopened", f"{item.kind}:{item.key}", item=item.id, scan=scan.id
            )
        elif not present and item.confirmed_scan_id is None:
            item.status, item.accepted_until = "fixed", None
            item.confirmed_scan_id, item.confirmed_at = scan.id, m.utcnow()
            _event(item, SYSTEM, f"confirmed: no longer present in scan {scan.id}")
            audit.record(
                db, SYSTEM, "remediation.confirmed", f"{item.kind}:{item.key}", item=item.id, scan=scan.id
            )
