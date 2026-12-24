"""Append-only record of authentication, configuration and state changes."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from backend.app.logs import request_id
from backend.app.models import AuditEvent


def record(
    db: Session,
    actor: str,
    action: str,
    target: str = "",
    *,
    outcome: str = "success",
    client: str = "",
    **details: Any,
) -> None:
    """Add an event to the caller's transaction, so that a change and its record are one unit."""
    db.add(
        AuditEvent(
            actor=actor[:64],
            action=action,
            target=target[:512],
            outcome=outcome,
            client=client[:64],
            request_id=request_id.get(),
            details=details,
        )
    )
