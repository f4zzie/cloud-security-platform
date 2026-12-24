"""Request ids, access log, security headers and a limit on request bodies (plain ASGI)."""

from __future__ import annotations

import logging
import time
import uuid

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.errors import error_response, unexpected_error
from backend.app.logs import request_id

log = logging.getLogger("cspm.access")

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
# Reports are downloaded or opened on their own; they carry one inline style sheet and no script.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox"
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=(), payment=()",
}


class _BodyTooLarge(Exception):
    pass


class RequestMiddleware:
    def __init__(self, app: ASGIApp, *, max_body: int, max_upload: int, hsts: bool) -> None:
        self.app = app
        self.max_body = max_body
        self.max_upload = max_upload
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        identifier = str(uuid.uuid4())
        token = request_id.set(identifier)
        path: str = scope["path"]
        started, status, sent = time.perf_counter(), 500, False

        async def send_with_headers(message: Message) -> None:
            nonlocal status, sent
            if message["type"] == "http.response.start":
                status, sent = message["status"], True
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = identifier
                headers.setdefault("Content-Security-Policy", CSP)
                for name, value in HEADERS.items():
                    headers.setdefault(name, value)
                if path.startswith("/api/"):
                    headers.setdefault("Cache-Control", "no-store")
                if self.hsts:
                    headers["Strict-Transport-Security"] = "max-age=31536000"
            await send(message)

        upload = "multipart/form-data" in dict(scope["headers"]).get(b"content-type", b"").decode("latin-1")
        limit, received = (self.max_upload if upload else self.max_body), 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _BodyTooLarge
            return message

        try:
            # No parameter needs one, and PostgreSQL refuses it in text.
            if "\x00" in path or b"%00" in scope["query_string"]:
                message = "The address contains a null character."
                await error_response(422, "invalid", message)(scope, receive, send_with_headers)
                return
            declared = dict(scope["headers"]).get(b"content-length", b"0")
            if declared.isdigit() and int(declared) > limit:
                raise _BodyTooLarge
            await self.app(scope, limited_receive, send_with_headers)
        except _BodyTooLarge:
            if not sent:
                message = f"The request body is larger than {limit // (1024 * 1024)} MiB."
                await error_response(413, "too_large", message)(scope, receive, send_with_headers)
        except Exception as error:
            response = unexpected_error(error, path)
            if not sent:
                await response(scope, receive, send_with_headers)
        finally:
            log.info(
                "request",
                extra={
                    "method": scope["method"],
                    "path": path,
                    "status": status,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                },
            )
            request_id.reset(token)
