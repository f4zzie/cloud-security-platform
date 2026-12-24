"""System status, catalogues and the cloud accounts that can be scanned."""

from __future__ import annotations

import importlib.util
import re
from typing import Any, Literal, Self

from fastapi import APIRouter
from pydantic import Field, model_validator
from sqlalchemy import select, text

from analyzers.checks import CHECKS
from attack_paths.analysis import DISCLAIMER
from attack_paths.escalation import NOT_COVERED, TECHNIQUES
from backend.app import __version__
from backend.app import models as m
from backend.app.api.auth import Body
from backend.app.deps import Admin, AppSettings, Db, RowId, Viewer
from backend.app.errors import Conflict, Invalid, NotFound
from backend.app.services import audit
from collectors import prowler_runner
from collectors.aws.guard import scanner_policy
from collectors.fixture import FIXTURES

public = APIRouter(tags=["system"])
router = APIRouter(tags=["system"])

_PATTERNS = {
    "aws": r"[0-9]{12}",
    "azure": r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",
    "gcp": r"[a-z][a-z0-9-]{4,28}[a-z0-9]",
}


class AccountBody(Body):
    name: str = Field(min_length=1, max_length=100)
    environment: Literal["production", "staging", "development", "unknown"] = "unknown"
    profile: str | None = Field(None, pattern=r"^[A-Za-z0-9_.@+-]{1,128}$")
    role_arn: str | None = Field(
        None, max_length=600, pattern=r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$"
    )
    external_id: str | None = Field(None, min_length=2, max_length=1224, pattern=r"^[A-Za-z0-9_+=,.@:/-]+$")
    regions: list[str] = Field(default_factory=list, max_length=40)

    @model_validator(mode="after")
    def _regions(self) -> Self:
        if not all(re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]", r) for r in self.regions):
            raise ValueError("regions must look like eu-west-1")
        if self.external_id and not self.role_arn:
            raise ValueError("an external ID is only used with a role")
        return self


class NewAccount(AccountBody):
    provider: Literal["aws", "azure", "gcp"]
    reference: str = Field(max_length=64)

    @model_validator(mode="after")
    def _reference(self) -> Self:
        if not re.fullmatch(_PATTERNS[self.provider], self.reference):
            raise ValueError("this is not a valid account, subscription or project id")
        if problem := _mismatch(self, self.provider, self.reference):
            raise ValueError(problem)
        return self


def _mismatch(body: AccountBody, provider: str, reference: str) -> str | None:
    if provider != "aws" and (body.profile or body.role_arn or body.regions):
        return "profile, role and regions apply to AWS only"
    if body.role_arn and body.role_arn.split(":")[4] != reference:
        return "the role belongs to another account"
    return None


def account_dict(row: m.CloudAccount) -> dict[str, Any]:
    names = (
        "id",
        "provider",
        "reference",
        "name",
        "environment",
        "profile",
        "role_arn",
        "regions",
        "created_at",
    )
    return {**{n: getattr(row, n) for n in names}, "has_external_id": row.external_id is not None}


@public.get("/health")
def health(db: Db) -> dict[str, str]:
    db.execute(text("SELECT 1"))
    return {"status": "ok"}


@router.get("/system")
def system(_: Viewer, settings: AppSettings) -> dict[str, Any]:
    def installed(*modules: str) -> bool:
        try:
            return all(importlib.util.find_spec(name) is not None for name in modules)
        except ModuleNotFoundError:
            return False

    return {
        "version": __version__,
        "environment": settings.environment,
        "live_scans": settings.live_scans,
        "providers": {
            "aws": True,
            "azure": installed("azure.identity", "azure.mgmt.compute", "azure.mgmt.storage"),
            "gcp": installed("googleapiclient", "google.auth"),
        },
        "prowler_installed": prowler_runner.available() is not None,
        "max_upload_mb": settings.max_upload_mb,
        "demo_snapshots": [{"name": k, "label": v} for k, v in FIXTURES.items()],
        "disclaimer": DISCLAIMER,
    }


@router.get("/checks")
def checks(_: Viewer) -> dict[str, Any]:
    return {"items": [c.to_dict() for c in CHECKS.values()]}


@router.get("/techniques")
def techniques(_: Viewer) -> dict[str, Any]:
    names = ("id", "name", "permissions", "prerequisites", "assumption", "reference")
    return {
        "items": [{n: getattr(t, n) for n in names} for t in TECHNIQUES],
        "not_covered": [{"permissions": p, "reason": r} for p, r in NOT_COVERED],
    }


@router.get("/accounts")
def accounts(_: Viewer, db: Db) -> dict[str, Any]:
    return {
        "items": [account_dict(a) for a in db.scalars(select(m.CloudAccount).order_by(m.CloudAccount.name))]
    }


@router.get("/accounts/scanner-policy")
def policy(_: Viewer) -> dict[str, Any]:
    """The IAM policy for the scanner role."""
    return scanner_policy()


@router.post("/accounts", status_code=201)
def add_account(body: NewAccount, caller: Admin, db: Db) -> dict[str, Any]:
    a = m.CloudAccount
    if db.scalar(select(a.id).where(a.provider == body.provider, a.reference == body.reference)):
        raise Conflict("This account is configured already.")
    row = a(**body.model_dump())
    db.add(row)
    db.flush()
    audit.record(db, caller.name, "account.create", f"{row.provider}:{row.reference}", name=row.name)
    db.commit()
    return account_dict(row)


@router.put("/accounts/{account_id}")
def change_account(account_id: RowId, body: AccountBody, caller: Admin, db: Db) -> dict[str, Any]:
    row = db.get(m.CloudAccount, account_id)
    if row is None:
        raise NotFound("There is no such cloud account.")
    # The stored external ID is never shown, so leaving it out keeps it.
    values = body.model_dump(exclude={"external_id"} if "external_id" not in body.model_fields_set else set())
    if problem := _mismatch(body, row.provider, row.reference):
        raise Invalid(problem)
    changed = [k for k, v in values.items() if getattr(row, k) != v]
    for key in changed:
        setattr(row, key, values[key])
    if row.role_arn is None:
        row.external_id = None
    audit.record(db, caller.name, "account.update", f"{row.provider}:{row.reference}", fields=changed)
    db.commit()
    return account_dict(row)


@router.delete("/accounts/{account_id}", status_code=204)
def remove_account(account_id: RowId, caller: Admin, db: Db) -> None:
    row = db.get(m.CloudAccount, account_id)
    if row is None:
        raise NotFound("There is no such cloud account.")
    audit.record(db, caller.name, "account.delete", f"{row.provider}:{row.reference}", name=row.name)
    db.delete(row)
    db.commit()
