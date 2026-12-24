"""Scans and everything that is read from one scan."""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated, Any, Literal

from fastapi import APIRouter, File, Form, Query, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from pydantic import Field
from sqlalchemy import select

from analyzers.iam.authorizer import Authorizer
from analyzers.iam.evaluator import Outcome
from analyzers.iam.explorer import ANONYMOUS, Answer, Explorer, QuestionError
from analyzers.model import SnapshotIndex
from attack_paths.analysis import ScoredPath
from attack_paths.graph import Fix
from attack_paths.whatif import FixError, simulate
from backend.app import models as m
from backend.app.api.auth import Body
from backend.app.deps import Admin, AnalysedScan, Analyst, AnyScan, AppSettings, Cache, Db, Runner, Viewer
from backend.app.errors import Conflict, Invalid, NotFound, TooLarge
from backend.app.middleware import REPORT_CSP
from backend.app.services import audit, history, queries, reports, scans, store
from collectors.documents import DocumentError
from collectors.fixture import parse_upload

router = APIRouter(prefix="/scans", tags=["scans"])

Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=10_000_000)]
Text = Annotated[str, Query(max_length=300)]
LongText = Annotated[str, Query(max_length=2100)]
Severity = Literal["", "critical", "high", "medium", "low", "informational"]
Assurance = Literal["", "VALIDATED", "CONDITIONAL", "THEORETICAL"]


class FixtureScan(Body):
    kind: Literal["demo"]
    snapshot: str = Field(max_length=64)


class LiveScan(Body):
    kind: Literal["live"]
    accounts: list[int] = Field(min_length=1, max_length=100)
    last_accessed: bool = False
    prowler: bool = False


class WhatIfBody(Body):
    fixes: list[Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]] = Field(min_length=1, max_length=20)


def read_upload(file: UploadFile, limit_mb: int) -> bytes:
    limit = limit_mb * 1024 * 1024
    raw = file.file.read(limit + 1)
    if len(raw) > limit:
        raise TooLarge(f"The file is larger than {limit_mb} MiB.")
    return raw


@router.get("")
def list_scans(_: Viewer, db: Db, limit: Limit = 50, offset: Offset = 0) -> dict[str, Any]:
    rows, total = queries.page(db, select(m.Scan).order_by(m.Scan.id.desc()), limit, offset)
    newest = store.latest_scan(db)
    return {
        "items": [queries.scan_dict(s) for s in rows],
        "total": total,
        "latest_id": newest.id if newest else None,
    }


@router.post("", status_code=202)
def start_scan(
    body: Annotated[FixtureScan | LiveScan, Field(discriminator="kind")],
    caller: Analyst,
    db: Db,
    settings: AppSettings,
    runner: Runner,
) -> dict[str, Any]:
    if isinstance(body, FixtureScan):
        scan = scans.queue_fixture(db, caller.name, body.snapshot)
    else:
        scan = scans.queue_live(
            db, settings, caller.name, body.accounts, last_accessed=body.last_accessed, prowler=body.prowler
        )
    db.commit()
    runner.wake()
    return queries.scan_dict(scan)


@router.post("/upload", status_code=202)
def upload_snapshot(
    caller: Analyst,
    db: Db,
    settings: AppSettings,
    runner: Runner,
    file: Annotated[UploadFile, File()],
    label: Annotated[str, Form(min_length=1, max_length=200, pattern=r"^[^\x00]+$")] = "Uploaded snapshot",
) -> dict[str, Any]:
    raw = read_upload(file, settings.max_upload_mb)
    try:
        snapshot = parse_upload(raw)
    except DocumentError as error:
        raise Invalid(f"The snapshot was not accepted: {error}.") from error
    scan = scans.store_upload(db, caller.name, snapshot, label)
    db.commit()
    runner.wake()
    return queries.scan_dict(scan)


@router.get("/{scan_id}")
def get_scan(_: Viewer, scan: AnyScan) -> dict[str, Any]:
    return queries.scan_dict(scan)


@router.delete("/{scan_id}", status_code=204)
def delete_scan(caller: Admin, scan: AnyScan, db: Db) -> None:
    if scan.status in ("queued", "running") or scan.analysis_status == "running":
        raise Conflict("The scan is still being worked on.")
    audit.record(db, caller.name, "scan.delete", str(scan.id), label=scan.label)
    store.delete_scan(db, scan)
    db.commit()


@router.post("/{scan_id}/analyse", status_code=202)
def analyse_again(caller: Analyst, scan: AnyScan, db: Db, runner: Runner) -> dict[str, Any]:
    if scan.status != "completed":
        raise Conflict("Only a completed scan can be analysed.")
    scan.analysis_status = "pending"
    audit.record(db, caller.name, "scan.analyse", str(scan.id))
    db.commit()
    runner.wake()
    return queries.scan_dict(scan)


@router.get("/{scan_id}/snapshot")
def download_snapshot(_: Analyst, scan: AnyScan, db: Db) -> Response:
    if scan.status != "completed":
        raise Conflict("The scan holds no snapshot.")
    body = store.load_snapshot(db, scan).model_dump_json(indent=1)
    return Response(body, media_type="application/json", headers=_attachment(f"snapshot-{scan.id}.json"))


@router.get("/{scan_id}/overview")
def overview(_: Viewer, scan: AnalysedScan, db: Db) -> dict[str, Any]:
    return queries.overview(db, scan)


@router.get("/{scan_id}/gaps")
def gaps(_: Viewer, scan: AnyScan, db: Db) -> dict[str, Any]:
    return {"items": queries.gaps(db, scan)}


# -- inventory ----------------------------------------------------------------------


@router.get("/{scan_id}/assets")
def assets(
    _: Viewer, scan: AnalysedScan, db: Db, q: Text = "", type: Text = "", account_id: Text = "",
    limit: Limit = 50, offset: Offset = 0,
) -> dict[str, Any]:  # fmt: skip
    rows, total = queries.page(db, queries.assets_query(scan, q, type, account_id), limit, offset)
    return {
        "items": [queries.asset_dict(r) for r in rows],
        "total": total,
        "types": sorted(scan.summary["assets_by_type"]),
    }


@router.get("/{scan_id}/asset")
def asset(_: Viewer, scan: AnalysedScan, db: Db, asset_id: LongText) -> dict[str, Any]:
    return queries.asset_detail(db, scan, asset_id)


# -- findings -----------------------------------------------------------------------


@router.get("/{scan_id}/findings")
def findings(
    _: Viewer, scan: AnalysedScan, db: Db, q: Text = "", status: Literal["", "pass", "fail", "unknown"] = "",
    severity: Severity = "", check_id: Text = "", account_id: Text = "", limit: Limit = 50, offset: Offset = 0,
) -> dict[str, Any]:  # fmt: skip
    query = queries.findings_query(
        scan, status=status, severity=severity, check_id=check_id, account_id=account_id, text=q
    )
    rows, total = queries.page(db, query, limit, offset)
    return {
        "items": [queries.finding_dict(r) for r in rows],
        "total": total,
        "counts": scan.summary["findings"],
    }


@router.get("/{scan_id}/findings/{fingerprint}")
def finding(_: Viewer, scan: AnalysedScan, db: Db, fingerprint: str) -> dict[str, Any]:
    return queries.finding_detail(db, scan, fingerprint)


# -- attack paths -------------------------------------------------------------------


@router.get("/{scan_id}/paths")
def paths(
    _: Viewer, scan: AnalysedScan, db: Db, q: Text = "", severity: Severity = "", assurance: Assurance = "",
    start: LongText = "", target: LongText = "", asset_id: LongText = "", limit: Limit = 50, offset: Offset = 0,
) -> dict[str, Any]:  # fmt: skip
    query = queries.paths_query(
        scan, severity=severity, assurance=assurance, start=start, target=target, asset_id=asset_id, text=q
    )
    rows, total = queries.page(db, query, limit, offset)
    p, n = m.AttackPathRow, m.GraphNodeRow

    def ends(column: Any) -> list[dict[str, str]]:
        ids = select(column).where(p.scan_id == scan.id)
        found = db.execute(
            select(n.node_id, n.label).where(n.scan_id == scan.id, n.node_id.in_(ids)).order_by(n.label)
        )
        return [{"id": i, "label": label} for i, label in found]

    return {
        "items": [queries.path_brief(r) for r in rows],
        "total": total,
        "starts": ends(p.start_node),
        "targets": ends(p.target_node),
        "search": scan.summary["search"],
        "implied": scan.summary["implied_paths"],
        "disclaimer": queries.DISCLAIMER,
    }


@router.get("/{scan_id}/paths/{key}")
def path(_: Viewer, scan: AnalysedScan, db: Db, key: str) -> dict[str, Any]:
    return queries.path_detail(db, scan, key)


@router.get("/{scan_id}/graph")
def graph(
    _: Viewer, scan: AnalysedScan, db: Db, severity: Severity = "", assurance: Assurance = "", start: LongText = "",
    target: LongText = "", asset_id: LongText = "", limit: Annotated[int, Query(ge=1, le=60)] = 25,
) -> dict[str, Any]:  # fmt: skip
    query = queries.paths_query(
        scan, severity=severity, assurance=assurance, start=start, target=target, asset_id=asset_id
    )
    return queries.path_graph(db, scan, query, limit)


@router.get("/{scan_id}/blocked")
def blocked(_: Viewer, scan: AnalysedScan, db: Db) -> dict[str, Any]:
    return {"items": queries.blocked(db, scan)}


@router.get("/{scan_id}/choke-points")
def choke_points(_: Viewer, scan: AnalysedScan, db: Db) -> dict[str, Any]:
    p = m.AttackPathRow
    titles = dict(db.execute(select(p.key, p.title).where(p.scan_id == scan.id)).all())
    return {**scan.choke_points, "path_titles": titles, "total_paths": len(titles)}


@router.get("/{scan_id}/fixes")
def fixes(_: Viewer, scan: AnalysedScan, db: Db) -> dict[str, Any]:
    """Every fix that some step of a path proposes, for the what-if page."""
    found = _fixes(db, scan)
    items = sorted(found.values(), key=lambda f: (-f["paths"], f["title"]))
    return {"items": items}


def _fixes(db: Db, scan: m.Scan) -> dict[str, dict[str, Any]]:
    p, s, e = m.AttackPathRow, m.PathStepRow, m.GraphEdgeRow
    steps = db.execute(
        select(s.edge_id, s.path_id, s.alternatives).join(p, p.id == s.path_id).where(p.scan_id == scan.id)
    )
    users: dict[str, set[int]] = {}
    for edge_id, path_id, alternatives in steps:
        for item in (edge_id, *alternatives):
            users.setdefault(item, set()).add(path_id)
    found: dict[str, dict[str, Any]] = {}
    touched: dict[str, set[int]] = {}
    for edge in db.scalars(select(e).where(e.scan_id == scan.id, e.edge_id.in_(users))):
        for fix in edge.detail["fixes"]:
            found.setdefault(fix["id"], fix)
            touched.setdefault(fix["id"], set()).update(users[edge.edge_id])
    return {k: {**fix, "paths": len(touched[k])} for k, fix in found.items()}


@router.post("/{scan_id}/what-if")
def what_if(body: WhatIfBody, _: Viewer, scan: AnalysedScan, db: Db, cache: Cache) -> dict[str, Any]:
    """Apply fixes to a copy of the snapshot and compute all paths again. Changes nothing."""
    known = _fixes(db, scan)
    missing = [i for i in body.fixes if i not in known]
    if missing:
        raise NotFound("The scan proposes no such fix.", {"fixes": missing})
    fields = ("kind", "target", "params", "title", "impact", "cli", "terraform")
    chosen = [Fix(**{f: known[i][f] for f in fields}) for i in dict.fromkeys(body.fixes)]
    analysis, context = cache.get(db, scan)
    try:
        result = simulate(analysis, chosen, context)
    except FixError as error:
        raise Invalid(f"These fixes cannot be combined: {error}.") from error

    def brief(path: ScoredPath) -> dict[str, Any]:
        return {"key": path.path.key, "title": path.title, "risk": path.risk.score, "severity": path.risk.severity,
                "assurance": path.path.assurance.name}  # fmt: skip

    return {
        "fixes": [f.to_dict() for f in result.fixes],
        "removed": [brief(p) for p in result.removed],
        "remaining": [brief(p) for p in result.remaining],
        "appeared": [brief(p) for p in result.appeared],
        "risk_before": result.before.total_risk,
        "risk_after": result.after.total_risk,
        "closed_pairs": len(result.closed_pairs),
        "complete": result.after.search.complete,
    }


# -- IAM explorer -------------------------------------------------------------------


def _answer(answer: Answer) -> dict[str, Any]:
    out = asdict(answer)
    out["decision"] = answer.decision.to_dict()
    return out


def _explorer(db: Db, cache: Cache, scan: m.Scan) -> Explorer:
    if scan.provider != "aws":
        raise Invalid("The IAM explorer works on AWS scans only.")
    index = SnapshotIndex(cache.get(db, scan)[0].snapshot)
    return Explorer(Authorizer(index))


@router.get("/{scan_id}/iam/principals")
def principals(_: Viewer, scan: AnalysedScan, db: Db) -> dict[str, Any]:
    query = queries.assets_query(scan).where(m.AssetRow.type.in_(("aws.iam.user", "aws.iam.role")))
    rows = sorted((r.version for r in db.scalars(query)), key=lambda v: (v.asset.type, v.name))
    items = [
        {"id": v.asset.asset_id, "name": v.name, "type": v.asset.type, "account_id": v.account_id}
        for v in rows
    ]
    return {
        "items": [
            {"id": ANONYMOUS, "name": "Anyone, without credentials", "type": "anonymous", "account_id": ""},
            *items,
        ]
    }


@router.get("/{scan_id}/iam/check")
def check(
    _: Viewer, scan: AnalysedScan, db: Db, cache: Cache, principal: LongText, action: Text, resource: LongText
) -> dict[str, Any]:
    explorer = _explorer(db, cache, scan)
    try:
        return {**_answer(explorer.check(principal, action, resource)), "assumptions": explorer.assumptions}
    except QuestionError as error:
        raise Invalid(f"{str(error)[:1].upper()}{str(error)[1:]}.") from error


@router.get("/{scan_id}/iam/who-can")
def who_can(
    _: Viewer, scan: AnalysedScan, db: Db, cache: Cache, action: Text, resource: LongText
) -> dict[str, Any]:
    explorer = _explorer(db, cache, scan)
    try:
        answers = list(explorer.who_can(action, resource))
    except QuestionError as error:
        raise Invalid(f"{str(error)[:1].upper()}{str(error)[1:]}.") from error
    order = [Outcome.ALLOW, Outcome.CONDITIONAL, Outcome.EXPLICIT_DENY, Outcome.IMPLICIT_DENY]
    answers.sort(key=lambda a: (order.index(a.decision.outcome), a.principal))
    # A plain "no policy allows it" is counted, not listed; refusals by a guardrail are worth reading.
    shown = [a for a in answers if a.decision.outcome is not Outcome.IMPLICIT_DENY]
    return {
        "items": [_answer(a) for a in shown],
        "evaluated": len(answers),
        "not_allowed": len(answers) - len(shown),
        "assumptions": explorer.assumptions,
    }


# -- history and reports ------------------------------------------------------------


@router.get("/{scan_id}/history")
def compare(
    _: Viewer, scan: AnalysedScan, db: Db, before: Annotated[int | None, Query(ge=1, le=2**31 - 1)] = None
) -> dict[str, Any]:
    """Compare with an earlier scan of the same accounts (default: the one before)."""
    earlier = db.get(m.Scan, before) if before else store.previous_scan(db, scan)
    if earlier is None:
        raise NotFound("There is no earlier scan of the same accounts to compare with.")
    if earlier.scope != scan.scope or earlier.analysis_version == 0:
        raise Invalid("The two scans do not cover the same accounts.")
    return history.diff(db, earlier, scan)


@router.get("/{scan_id}/trend")
def trend(_: Viewer, scan: AnalysedScan, db: Db) -> dict[str, Any]:
    return {"items": queries.trend(db, scan)}


def _attachment(name: str) -> dict[str, str]:
    return {"Content-Disposition": f'attachment; filename="{name}"'}


@router.get("/{scan_id}/report")
def report(
    caller: Viewer,
    scan: AnalysedScan,
    db: Db,
    format: Literal["html", "json", "csv"] = "html",
    kind: Literal["paths", "findings", "assets"] = "paths",
) -> Response:
    if format == "csv":
        text = reports.as_csv(db, scan, kind)
        response = Response(
            text, media_type="text/csv; charset=utf-8", headers=_attachment(f"{kind}-scan-{scan.id}.csv")
        )
    elif format == "json":
        response = JSONResponse(
            jsonable_encoder(reports.build(db, scan)), headers=_attachment(f"report-scan-{scan.id}.json")
        )
    else:
        headers = {**_attachment(f"report-scan-{scan.id}.html"), "Content-Security-Policy": REPORT_CSP}
        response = Response(reports.html(db, scan), media_type="text/html; charset=utf-8", headers=headers)
    store.require_scan(db, scan)
    # Recorded last: building a report takes a while, and a write would lock out others meanwhile.
    audit.record(
        db, caller.name, "report.download", str(scan.id), format=format, kind=kind if format == "csv" else ""
    )
    db.commit()
    return response
