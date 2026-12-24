"""Request dependencies: database, caller, role and CSRF checks."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, Path, Request
from sqlalchemy.orm import Session

from backend.app import models as m
from backend.app import security
from backend.app.config import Settings
from backend.app.errors import Conflict, Forbidden, NotAuthenticated, NotFound
from backend.app.services import auth
from backend.app.services.cache import AnalysisCache
from backend.app.services.scans import ScanRunner

COOKIE = "cspm_session"
DEVICE_COOKIE = "cspm_device"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.factory() as db:
        yield db


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_runner(request: Request) -> ScanRunner:
    runner: ScanRunner = request.app.state.runner
    return runner


def get_cache(request: Request) -> AnalysisCache:
    cache: AnalysisCache = request.app.state.cache
    return cache


# The session ends before the answer is sent: whatever a handler did not commit is gone by then, and a
# slow client holds no database connection. Every handler that writes commits itself.
Db = Annotated[Session, Depends(get_db, scope="function")]
AppSettings = Annotated[Settings, Depends(get_app_settings)]
Runner = Annotated[ScanRunner, Depends(get_runner)]
Cache = Annotated[AnalysisCache, Depends(get_cache)]


@dataclass(frozen=True)
class Caller:
    user: m.User
    session: m.UserSession
    csrf: str

    @property
    def name(self) -> str:
        return self.user.username


def client_address(request: Request) -> str:
    return request.client.host if request.client else ""


def check_origin(request: Request) -> None:
    """Browsers state where a state-changing request comes from; other sites are refused."""
    origin = request.headers.get("origin")
    if origin and urlsplit(origin).netloc != request.headers.get("host"):
        raise Forbidden("The request comes from another site.")


def get_caller(request: Request, db: Db, settings: AppSettings) -> Caller:
    token = request.cookies.get(COOKIE)
    session = auth.resolve(db, settings, token) if token else None
    if session is None or token is None:
        raise NotAuthenticated("Log in to continue.")
    csrf = security.csrf_token(settings.secret_key.get_secret_value(), token)
    if request.method not in SAFE_METHODS:
        check_origin(request)
        if not security.same(request.headers.get(CSRF_HEADER, ""), csrf):
            raise Forbidden("The CSRF token is missing or wrong.")
    return Caller(session.user, session, csrf)


def require(role: str) -> Callable[..., Caller]:
    level = security.ROLES.index(role)

    def dependency(caller: Annotated[Caller, Depends(get_caller)]) -> Caller:
        if security.ROLES.index(caller.user.role) < level:
            raise Forbidden(f"This needs the {role} role.")
        return caller

    dependency.__name__ = f"require_{role}"
    return dependency


Viewer = Annotated[Caller, Depends(require("viewer"))]
Analyst = Annotated[Caller, Depends(require("analyst"))]
Admin = Annotated[Caller, Depends(require("admin"))]


RowId = Annotated[int, Path(ge=1, le=2**31 - 1)]  # what an INTEGER column can hold


def any_scan(scan_id: RowId, db: Db) -> m.Scan:
    scan = db.get(m.Scan, scan_id)
    if scan is None:
        raise NotFound("There is no such scan.")
    return scan


def analysed_scan(scan: Annotated[m.Scan, Depends(any_scan)]) -> m.Scan:
    if scan.analysis_version == 0:
        raise Conflict(
            "This scan has no results yet.", {"status": scan.status, "analysis": scan.analysis_status}
        )
    return scan


AnyScan = Annotated[m.Scan, Depends(any_scan)]
AnalysedScan = Annotated[m.Scan, Depends(analysed_scan)]
