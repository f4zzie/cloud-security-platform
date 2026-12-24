"""Scan jobs: one background thread collects, analyses and stores."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from analyzers.model import Snapshot
from analyzers.sensitivity import Override
from attack_paths.assessment import assess
from attack_paths.chokepoints import ChokePointFinder
from backend.app import models as m
from backend.app.config import Settings
from backend.app.errors import Conflict, Forbidden, Invalid
from backend.app.services import audit, external, remediation, store
from collectors import prowler_runner
from collectors.aws.collector import AwsCollector
from collectors.aws.session import AwsTarget
from collectors.azure import AzureCollector
from collectors.base import Collector, CollectorError
from collectors.fixture import FIXTURES, FixtureCollector
from collectors.gcp import GcpCollector

log = logging.getLogger("cspm.scans")
HOUSEKEEPING = timedelta(minutes=1)


def overrides(db: Session) -> dict[str, Override]:
    rows = db.scalars(select(m.AssetOverride))
    return {r.asset_id: Override(r.sensitivity, r.criticality) for r in rows}  # type: ignore[arg-type]


# -- requests -----------------------------------------------------------------------


def queue_fixture(db: Session, actor: str, name: str) -> m.Scan:
    if name not in FIXTURES:
        raise Invalid("There is no such demo snapshot.")
    return _queue(db, actor, FIXTURES[name], "fixture", "aws", True, {"fixture": name})


def queue_live(
    db: Session,
    settings: Settings,
    actor: str,
    account_keys: list[int],
    *,
    last_accessed: bool,
    prowler: bool,
) -> m.Scan:
    if not settings.live_scans:
        raise Forbidden("Live scans are turned off on this server.")
    accounts = list(
        db.scalars(
            select(m.CloudAccount).where(m.CloudAccount.id.in_(account_keys)).order_by(m.CloudAccount.id)
        )
    )
    if not accounts or len(accounts) != len(set(account_keys)):
        raise Invalid("Choose at least one configured cloud account.")
    providers = {a.provider for a in accounts}
    if len(providers) > 1:
        raise Invalid("One scan can cover accounts of one provider only.")
    if providers != {"aws"} and len(accounts) > 1:
        raise Invalid("Azure and Google Cloud scans cover one account each.")
    if prowler and (providers != {"aws"} or not prowler_runner.available()):
        raise Invalid("Prowler can only be run for AWS accounts and must be installed on the server.")
    label = ", ".join(a.name for a in accounts)[:200]
    parameters = {"accounts": [a.id for a in accounts], "last_accessed": last_accessed, "prowler": prowler}
    return _queue(db, actor, label, "live", providers.pop(), False, parameters)


def _queue(
    db: Session,
    actor: str,
    label: str,
    source: str,
    provider: str,
    synthetic: bool,
    parameters: dict[str, Any],
) -> m.Scan:
    active = db.scalar(select(m.Scan.id).where(m.Scan.status.in_(("queued", "running"))).limit(1))
    if active and source == "live":
        raise Conflict("Another scan is waiting or running.", {"scan_id": active})
    scan = m.Scan(
        status="queued", label=label, source=source, provider=provider, synthetic=synthetic, parameters=parameters,
        requested_by=actor,
    )  # fmt: skip
    db.add(scan)
    db.flush()
    audit.record(db, actor, "scan.request", str(scan.id), source=source, label=label)
    return scan


def store_upload(db: Session, actor: str, snapshot: Snapshot, label: str) -> m.Scan:
    """Uploaded snapshots are validated and stored at once; only the analysis is queued."""
    now = m.utcnow()
    scan = m.Scan(
        status="completed", label=label, source="upload", provider=snapshot.provider, synthetic=snapshot.synthetic,
        requested_by=actor, started_at=now, finished_at=now,
    )  # fmt: skip
    db.add(scan)
    db.flush()
    store.save_snapshot(db, scan, snapshot)
    audit.record(db, actor, "scan.upload", str(scan.id), assets=len(snapshot.assets), label=label)
    return scan


# -- execution ----------------------------------------------------------------------


def aws_target(account: m.CloudAccount) -> AwsTarget:
    tags = {} if account.environment == "unknown" else {"environment": account.environment}
    return AwsTarget(
        account_id=account.reference, name=account.name, profile=account.profile, role_arn=account.role_arn,
        external_id=account.external_id, regions=tuple(account.regions), tags=tags,
    )  # fmt: skip


def build_collector(db: Session, scan: m.Scan) -> Collector:
    if scan.source == "fixture":
        return FixtureCollector(scan.parameters["fixture"])
    keys = scan.parameters["accounts"]
    accounts = list(
        db.scalars(select(m.CloudAccount).where(m.CloudAccount.id.in_(keys)).order_by(m.CloudAccount.id))
    )
    if len(accounts) != len(keys):
        raise CollectorError("a cloud account of this scan was removed")
    if scan.provider == "aws":
        return AwsCollector([aws_target(a) for a in accounts], last_accessed=scan.parameters["last_accessed"])
    if scan.provider == "azure":
        return AzureCollector(accounts[0].reference, accounts[0].name)
    return GcpCollector(accounts[0].reference, accounts[0].name)


class ScanRunner:
    """Runs queued work one job at a time, so that a scan never competes with another."""

    def __init__(self, factory: sessionmaker[Session], settings: Settings) -> None:
        self.factory = factory
        self.settings = settings
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._cleaned = 0.0

    def start(self) -> None:
        self.recover()
        self._thread = threading.Thread(target=self._loop, name="scan-runner", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=10)

    def wake(self) -> None:
        self._wake.set()

    def recover(self) -> None:
        """After a restart nothing is running: say so instead of leaving jobs "running" forever."""
        with self.factory() as db:
            for scan in db.scalars(select(m.Scan).where(m.Scan.status == "running")):
                scan.status, scan.finished_at = "interrupted", m.utcnow()
                scan.error = "The server stopped while this scan was running. Start it again."
            for scan in db.scalars(select(m.Scan).where(m.Scan.analysis_status == "running")):
                scan.analysis_status = "pending"
            db.commit()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                busy = self.run_next()
            except Exception:  # the thread must survive, e.g. a database restart
                log.exception("scan runner error")
                busy = False
                self._stop.wait(5)
            if not busy:
                self._wake.wait(timeout=30)
                self._wake.clear()

    def run_all(self) -> None:
        """Work through the queue in the calling thread (command line and tests)."""
        while self.run_next():
            pass

    def run_next(self) -> bool:
        self._housekeeping()
        with self.factory() as db:
            scan = db.scalar(select(m.Scan).where(m.Scan.status == "queued").order_by(m.Scan.id).limit(1))
            if scan:
                self._guarded(db, scan.id, self._collect)
                return True
            waiting = select(m.Scan).where(m.Scan.status == "completed", m.Scan.analysis_status == "pending")
            scan = db.scalar(waiting.order_by(m.Scan.collected_at, m.Scan.id).limit(1))
            if scan:
                self._guarded(db, scan.id, self._analyse)
                return True
        return False

    def _housekeeping(self) -> None:
        if time.monotonic() - self._cleaned < HOUSEKEEPING.total_seconds() and self._cleaned:
            return
        self._cleaned = time.monotonic()
        with self.factory() as db:
            remediation.expire_acceptances(db)
            db.execute(delete(m.UserSession).where(m.UserSession.expires_at < m.utcnow()))
            db.commit()

    def _guarded(self, db: Session, scan_id: int, work: Callable[[Session, m.Scan], None]) -> None:
        """Run one step; a failure is stored on the scan where the user can see it."""
        scan = db.get(m.Scan, scan_id)
        if scan is None:
            return
        collecting = scan.status == "queued"
        try:
            work(db, scan)
            db.commit()
            return
        except CollectorError as error:
            message = str(error)
        except Exception:
            log.exception("scan failed", extra={"scan_id": scan_id})
            message = f"Internal error. The server log has the details for scan {scan_id}."
        db.rollback()
        db.expire_all()
        scan = db.get(m.Scan, scan_id)
        if scan is None:  # deleted while it was worked on: there is nothing left to report about
            log.warning("scan %s was deleted while it was worked on", scan_id)
            return
        scan.error, scan.finished_at = message, m.utcnow()
        if collecting:
            scan.status = "failed"
        scan.analysis_status = "failed"
        audit.record(db, remediation.SYSTEM, "scan.finish", str(scan_id), outcome="failure", error=message)
        db.commit()

    def _collect(self, db: Session, scan: m.Scan) -> None:
        scan.status, scan.started_at = "running", m.utcnow()
        db.commit()

        def progress(text: str) -> None:
            scan.progress = text[:200]
            db.commit()

        snapshot = build_collector(db, scan).collect(progress)
        progress("storing the snapshot")
        store.save_snapshot(db, scan, snapshot)
        if scan.parameters.get("prowler"):
            self._prowler(db, scan, progress)
        scan.status, scan.finished_at, scan.progress = "completed", m.utcnow(), ""
        audit.record(
            db,
            remediation.SYSTEM,
            "scan.finish",
            str(scan.id),
            assets=len(snapshot.assets),
            gaps=len(snapshot.gaps),
        )

    @staticmethod
    def _prowler(db: Session, scan: m.Scan, progress: Callable[[str], None]) -> None:
        """Prowler is an addition: if it fails, the scan still counts and the gap is recorded."""
        for key in scan.parameters["accounts"]:
            account = db.get_one(m.CloudAccount, key)
            progress(f"{account.name}: running Prowler")
            try:
                findings = prowler_runner.run(aws_target(account))
            except (CollectorError, ValueError) as error:
                db.add(
                    m.CoverageGapRow(
                        scan_id=scan.id, account_id=account.reference, region="global", service="prowler", operation="run",
                        code="ProwlerFailed", message=str(error), asset_types=[],
                    )
                )  # fmt: skip
                continue
            external.save_import(db, scan.requested_by, findings)

    def _analyse(self, db: Session, scan: m.Scan) -> None:
        scan.analysis_status = "running"
        db.commit()
        snapshot = store.load_snapshot(db, scan)
        imported = external.findings_for(db, scan)
        chosen = overrides(db)
        # Computing takes minutes for a large organisation. No transaction may stay open meanwhile: on
        # SQLite a single uncommitted write would make every login and every change wait.
        db.commit()
        result = assess(snapshot, chosen, imported)
        deadline = time.monotonic() + self.settings.choke_point_seconds
        finder = ChokePointFinder(result.context, expired=lambda: time.monotonic() > deadline)
        report = finder.report(result.analysis, verify=self.settings.choke_points_verified)
        store.save_assessment(db, scan, result)
        external.save_links(db, scan, imported, result.links)
        scan.choke_points = store.choke_points_dict(report)
        first = scan.analysis_version == 0
        scan.analysis_version += 1
        scan.error = ""
        db.flush()
        if first:
            remediation.reconcile(db, scan)
        # A change that arrived meanwhile set the status back to pending; keep that.
        current = db.scalar(select(m.Scan.analysis_status).where(m.Scan.id == scan.id))
        if current == "running":
            scan.analysis_status = "ready"
