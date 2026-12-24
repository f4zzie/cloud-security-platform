"""Structured logs: one JSON object per line, with the request id."""

from __future__ import annotations

import json
import logging
import re
from contextvars import ContextVar
from datetime import UTC, datetime

request_id: ContextVar[str] = ContextVar("request_id", default="")

_STANDARD = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime", "color_message"}
_SENSITIVE_NAME = re.compile(r"password|secret|token|cookie|authorization|external_id", re.IGNORECASE)
_SENSITIVE_TEXT = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|(?<=://)[^/\s:@]+:[^/\s@]+(?=@)|\baws_secret_access_key\s*=\s*\S+", re.IGNORECASE
)  # fmt: skip


def redact(text: str) -> str:
    return _SENSITIVE_TEXT.sub("[redacted]", text)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        if current := request_id.get():
            entry["request_id"] = current
        for name, value in record.__dict__.items():
            if name in _STANDARD:
                continue
            if _SENSITIVE_NAME.search(name):
                value = "[redacted]"
            entry[name] = redact(value) if isinstance(value, str) else value
        if record.exc_info:
            entry["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(entry, default=str)


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "alembic"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.propagate = True
    logging.getLogger("uvicorn.access").disabled = True  # the middleware logs requests
    logging.getLogger("botocore").setLevel(logging.WARNING)  # its debug output holds credentials
    logging.getLogger("azure").setLevel(logging.WARNING)
    logging.getLogger("alembic").setLevel(logging.WARNING)
