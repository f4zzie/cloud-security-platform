"""Application factory. ``cspm serve`` runs it."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from backend.app import __version__
from backend.app.api import accounts, auth, scans, work
from backend.app.config import Settings, get_settings
from backend.app.db import create_db_engine, is_current, session_factory
from backend.app.errors import NotFound, install_error_handlers
from backend.app.middleware import RequestMiddleware
from backend.app.services.cache import AnalysisCache
from backend.app.services.scans import ScanRunner

API = "/api/v1"
PUBLIC_ROUTES = frozenset({("POST", f"{API}/auth/login"), ("GET", f"{API}/health")})


class SchemaOutdated(RuntimeError):
    pass


def create_app(settings: Settings | None = None, *, start_runner: bool = True) -> FastAPI:
    settings = settings or get_settings()
    engine = create_db_engine(settings.database_url)
    factory = session_factory(engine)
    runner = ScanRunner(factory, settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if not is_current(engine):
            raise SchemaOutdated("The database schema is not up to date. Run: cspm migrate")
        if start_runner:
            runner.start()
        yield
        runner.stop()
        engine.dispose()

    app = FastAPI(
        title="Cloud Security Posture and Attack Path Analysis Platform",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings, app.state.engine, app.state.factory = settings, engine, factory
    app.state.runner, app.state.cache = runner, AnalysisCache()

    # Routers named ``public`` need no login. Every other route declares the role it needs, and a
    # test calls each of them without a session.
    api = APIRouter(prefix=API)
    for router in (auth.public, accounts.public, auth.router, accounts.router, scans.router, work.router):
        api.include_router(router)
    app.include_router(api)

    install_error_handlers(app)
    # An upload request may carry two files.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    app.add_middleware(
        RequestMiddleware,
        max_body=1024 * 1024,
        max_upload=(2 * settings.max_upload_mb + 1) * 1024 * 1024,
        hsts=bool(settings.cookie_secure),
    )
    if settings.trusted_proxies:
        app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=[str(p) for p in settings.trusted_proxies])
    _serve_frontend(app, settings)
    return app


def _serve_frontend(app: FastAPI, settings: Settings) -> None:
    index = settings.frontend_dist / "index.html"
    if (settings.frontend_dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=settings.frontend_dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str) -> FileResponse:
        """Every other address belongs to the client-side router; ``path`` is never opened."""
        if path == "api" or path.startswith("api/"):
            raise NotFound("There is no such endpoint.")
        if not index.is_file():
            raise NotFound("The user interface is not built. See docs/INSTALLATION.md.")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
