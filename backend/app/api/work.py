"""Imports from other scanners, sensitivity overrides and remediation tracking."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, File, Query, UploadFile
from pydantic import AwareDatetime, Field
from sqlalchemy import func, select

from backend.app import models as m
from backend.app.api.auth import Body
from backend.app.api.scans import Limit, LongText, Offset, Text, read_upload
from backend.app.deps import Analyst, AppSettings, Db, RowId, Runner, Viewer
from backend.app.errors import Invalid, NotFound
from backend.app.services import audit, external, queries, remediation
from collectors.documents import DocumentError
from collectors.importers import ExternalFinding, parse_custodian, parse_prowler

router = APIRouter(tags=["work"])

Level = Literal["critical", "high", "medium", "low"]


# -- imports ------------------------------------------------------------------------


def _save(db: Db, runner: Runner, actor: str, findings: list[ExternalFinding]) -> dict[str, Any]:
    if not findings:
        raise Invalid("The file contains no findings.")
    result = external.save_import(db, actor, findings)
    db.commit()
    runner.wake()
    return result


@router.post("/imports/prowler", status_code=202)
def import_prowler(
    caller: Analyst, db: Db, settings: AppSettings, runner: Runner, file: Annotated[UploadFile, File()]
) -> dict[str, Any]:
    raw = read_upload(file, settings.max_upload_mb)
    try:
        return _save(db, runner, caller.name, parse_prowler(raw))
    except DocumentError as error:
        raise Invalid(f"The Prowler file was not accepted: {error}.") from error


@router.post("/imports/custodian", status_code=202)
def import_custodian(
    caller: Analyst,
    db: Db,
    settings: AppSettings,
    runner: Runner,
    metadata: Annotated[UploadFile, File()],
    resources: Annotated[UploadFile, File()],
) -> dict[str, Any]:
    raw = [read_upload(f, settings.max_upload_mb) for f in (metadata, resources)]
    try:
        return _save(db, runner, caller.name, parse_custodian(*raw))
    except DocumentError as error:
        raise Invalid(f"The Custodian files were not accepted: {error}.") from error


@router.get("/external-findings")
def external_findings(
    _: Viewer,
    db: Db,
    q: Text = "",
    source: Literal["", "prowler", "custodian"] = "",
    status: Literal["", "pass", "fail", "manual"] = "",
    relation: Literal["", "confirms", "contradicts", "fills_gap", "new", "unmatched"] = "",
    scan_id: Annotated[int | None, Query(ge=1, le=2**31 - 1)] = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    e = m.ExternalFindingRow
    query = select(e)
    for column, value in (
        (e.source, source),
        (e.status, status),
        (e.relation, relation),
        (e.scan_id, scan_id),
    ):
        if value:
            query = query.where(column == value)
    if q:
        query = query.where(queries.contains(q, e.title, e.check_id, e.resource_id))
    ordered = query.order_by(e.raises_risk.desc(), e.status, e.check_id, e.id)
    rows, total = queries.page(db, ordered, limit, offset)
    counted = select(e.relation, func.count(e.id)).group_by(e.relation)
    if scan_id:
        counted = counted.where(e.scan_id == scan_id)
    return {
        "items": [queries.external_dict(r) for r in rows],
        "total": total,
        "relations": dict(db.execute(counted).all()),
    }


# -- overrides ----------------------------------------------------------------------


class OverrideBody(Body):
    asset_id: str = Field(min_length=1, max_length=2048)
    sensitivity: Level | None = None
    criticality: Level | None = None
    note: str = Field("", max_length=2000)


@router.get("/overrides")
def overrides(_: Viewer, db: Db) -> dict[str, Any]:
    rows = db.scalars(select(m.AssetOverride).order_by(m.AssetOverride.asset_id))
    return {"items": [queries.override_dict(r) for r in rows]}


def _reanalyse(db: Db, asset_id: str) -> int:
    v = m.AssetVersion
    query = (
        select(v.account_id)
        .join(m.AssetRow, m.AssetRow.id == v.asset_pk)
        .where(m.AssetRow.asset_id == asset_id)
    )
    accounts = set(db.scalars(query))
    if not accounts:
        raise NotFound("No scan contains this resource.")
    return external.request_analysis(db, accounts)


@router.put("/overrides")
def set_override(body: OverrideBody, caller: Analyst, db: Db, runner: Runner) -> dict[str, Any]:
    if body.sensitivity is None and body.criticality is None:
        raise Invalid("Choose a sensitivity or a criticality.")
    _reanalyse(db, body.asset_id)
    row = db.get(m.AssetOverride, body.asset_id) or m.AssetOverride(asset_id=body.asset_id)
    row.sensitivity, row.criticality, row.note = body.sensitivity, body.criticality, body.note
    row.updated_by, row.updated_at = caller.name, m.utcnow()
    db.add(row)
    audit.record(
        db,
        caller.name,
        "override.set",
        body.asset_id,
        sensitivity=body.sensitivity,
        criticality=body.criticality,
    )
    db.commit()
    runner.wake()
    return queries.override_dict(row)


@router.delete("/overrides", status_code=204)
def clear_override(caller: Analyst, db: Db, runner: Runner, asset_id: LongText) -> None:
    row = db.get(m.AssetOverride, asset_id)
    if row is None:
        raise NotFound("This resource has no override.")
    db.delete(row)
    audit.record(db, caller.name, "override.clear", asset_id)
    _reanalyse(db, asset_id)
    db.commit()
    runner.wake()


# -- remediation --------------------------------------------------------------------


class NewItem(Body):
    scan_id: int = Field(ge=1, le=2**31 - 1)
    kind: Literal["finding", "path"]
    key: str = Field(pattern=r"^[0-9a-f]{16,32}$")
    assignee: str = Field("", max_length=64)
    note: str = Field("", max_length=2000)


class ItemChange(Body):
    status: Literal["open", "in_progress", "accepted_risk", "fixed"] | None = None
    assignee: str | None = Field(None, max_length=64)
    accepted_until: AwareDatetime | None = None
    note: str = Field("", max_length=2000)


@router.get("/remediation")
def remediation_items(
    _: Viewer,
    db: Db,
    scope: Annotated[str, Query(max_length=64)] = "",
    status: Literal["", "open", "in_progress", "accepted_risk", "fixed"] = "",
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    r = m.RemediationItem
    query = select(r)
    if scope:
        query = query.where(r.scope == scope)
    if status:
        query = query.where(r.status == status)
    rows, total = queries.page(db, query.order_by(r.risk.desc(), r.id), limit, offset)
    return {"items": [queries.remediation_dict(x) for x in rows], "total": total}


@router.post("/remediation", status_code=201)
def track(body: NewItem, caller: Analyst, db: Db) -> dict[str, Any]:
    scan = db.get(m.Scan, body.scan_id)
    if scan is None:
        raise NotFound("There is no such scan.")
    item = remediation.create(db, caller.name, scan, body.kind, body.key, body.assignee, body.note)
    db.commit()
    return queries.remediation_dict(item, events=True)


@router.get("/remediation/{item_id}")
def remediation_item(_: Viewer, item_id: RowId, db: Db) -> dict[str, Any]:
    item = db.get(m.RemediationItem, item_id)
    if item is None:
        raise NotFound("There is no such remediation item.")
    return queries.remediation_dict(item, events=True)


@router.patch("/remediation/{item_id}")
def change_item(item_id: RowId, body: ItemChange, caller: Analyst, db: Db) -> dict[str, Any]:
    until: datetime | None = body.accepted_until
    item = remediation.update(
        db,
        caller.name,
        item_id,
        status=body.status,
        assignee=body.assignee,
        accepted_until=until,
        note=body.note,
    )
    db.commit()
    return queries.remediation_dict(item, events=True)
