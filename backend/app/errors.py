"""One error shape for the whole API."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError
from starlette.exceptions import HTTPException

from backend.app.logs import request_id

log = logging.getLogger("cspm.errors")


class AppError(Exception):
    status = 400
    code = "bad_request"

    def __init__(self, message: str, details: Any = None, headers: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details
        self.headers = headers


class NotAuthenticated(AppError):
    status, code = 401, "not_authenticated"


class Forbidden(AppError):
    status, code = 403, "forbidden"


class NotFound(AppError):
    status, code = 404, "not_found"


class Conflict(AppError):
    status, code = 409, "conflict"


class TooLarge(AppError):
    status, code = 413, "too_large"


class Invalid(AppError):
    status, code = 422, "invalid"


class TooManyRequests(AppError):
    status, code = 429, "too_many_requests"


def error_response(
    status: int, code: str, message: str, details: Any = None, headers: dict[str, str] | None = None
) -> JSONResponse:
    body = {"code": code, "message": message, "details": details, "request_id": request_id.get()}
    return JSONResponse({"error": body}, status, headers)


_HTTP_CODES = {404: "not_found", 405: "method_not_allowed", 413: "too_large", 415: "unsupported_media_type"}


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app(_: Request, error: AppError) -> JSONResponse:
        return error_response(error.status, error.code, error.message, error.details, error.headers)

    @app.exception_handler(HTTPException)
    async def _http(_: Request, error: HTTPException) -> JSONResponse:
        code = _HTTP_CODES.get(error.status_code, "http_error")
        return error_response(error.status_code, code, str(error.detail), headers=dict(error.headers or {}))

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, error: RequestValidationError) -> JSONResponse:
        # The rejected input is left out: it may be a password.
        details = [{"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]} for e in error.errors()]  # fmt: skip
        return error_response(422, "invalid", "The request is not valid.", details)

    @app.exception_handler(IntegrityError)
    @app.exception_handler(StaleDataError)
    async def _changed(request: Request, error: Exception) -> JSONResponse:
        """Someone else created, changed or deleted the same thing at the same time."""
        log.warning("conflicting change", exc_info=error, extra={"path": request.url.path})
        message = "The data was changed by another request at the same time. Load the page again."
        return error_response(409, "conflict", message)


def unexpected_error(error: Exception, path: str) -> JSONResponse:
    """Log the details, tell the caller only the request id. Called by the outermost middleware,
    so that this response carries the same headers as every other."""
    log.error("unhandled error", exc_info=error, extra={"path": path})
    return error_response(500, "internal_error", "Something went wrong on the server.")
