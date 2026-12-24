"""Database tables. docs/DATABASE.md describes them."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator


def utcnow() -> datetime:
    return datetime.now(UTC)


class UtcDateTime(TypeDecorator[datetime]):
    """Aware timestamps on every database; SQLite itself drops the zone."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("timestamps must be timezone-aware")
        return value.astimezone(UTC) if value else None

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_N_name)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON, datetime: UtcDateTime}


# -- people -------------------------------------------------------------------------


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)  # stored in lower case
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_login_at: Mapped[datetime | None]


class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime]
    user: Mapped[User] = relationship(lazy="joined")


class LoginThrottle(Base):
    """Counters of failed password attempts, see services/throttle.py."""

    __tablename__ = "login_throttle"
    key: Mapped[str] = mapped_column(String(160), primary_key=True)
    failures: Mapped[int]
    last_at: Mapped[datetime] = mapped_column(index=True)
    blocked_until: Mapped[datetime | None]


class AuditEvent(Base):
    """Append-only: database triggers refuse UPDATE and DELETE."""

    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64), index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(512), default="")
    outcome: Mapped[str] = mapped_column(String(16), default="success")
    client: Mapped[str] = mapped_column(String(64), default="")
    request_id: Mapped[str] = mapped_column(String(36), default="")
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)


# -- scope and scans ----------------------------------------------------------------


class CloudAccount(Base):
    """How to reach an account. Never holds keys: only names that the host's own cloud
    credential chain resolves."""

    __tablename__ = "cloud_accounts"
    __table_args__ = (UniqueConstraint("provider", "reference"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(8))
    reference: Mapped[str] = mapped_column(String(64))  # account, subscription or project id
    name: Mapped[str] = mapped_column(String(100))
    environment: Mapped[str] = mapped_column(String(16), default="unknown")
    profile: Mapped[str | None] = mapped_column(String(128))
    role_arn: Mapped[str | None] = mapped_column(String(600))
    external_id: Mapped[str | None] = mapped_column(String(1224))
    regions: Mapped[list[Any]] = mapped_column(default=list)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_scope_collected_at", "scope", "collected_at"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[str] = mapped_column(
        String(16), index=True
    )  # queued, running, completed, failed, interrupted
    # The analysis can be repeated after overrides or imports change; the snapshot cannot change.
    analysis_status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    analysis_version: Mapped[int] = mapped_column(Integer, default=0)
    label: Mapped[str] = mapped_column(String(200))
    source: Mapped[str] = mapped_column(String(16))  # live, fixture, upload
    provider: Mapped[str] = mapped_column(String(8))
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    scope: Mapped[str] = mapped_column(String(64), default="")  # scans of the same accounts share it
    parameters: Mapped[dict[str, Any]] = mapped_column(default=dict)
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    collected_at: Mapped[datetime | None]
    progress: Mapped[str] = mapped_column(String(200), default="")
    error: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    regions: Mapped[list[Any]] = mapped_column(default=list)
    accounts: Mapped[list[Any]] = mapped_column(default=list)
    summary: Mapped[dict[str, Any]] = mapped_column(default=dict)
    choke_points: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # Overrides and imported results that the stored risk scores were computed with
    risk_context: Mapped[dict[str, Any]] = mapped_column(default=dict)


class CoverageGapRow(Base):
    __tablename__ = "coverage_gaps"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    account_id: Mapped[str] = mapped_column(String(64))
    region: Mapped[str] = mapped_column(String(64))
    service: Mapped[str] = mapped_column(String(64))
    operation: Mapped[str] = mapped_column(String(128))
    code: Mapped[str] = mapped_column(String(128))
    message: Mapped[str] = mapped_column(Text)
    asset_types: Mapped[list[Any]] = mapped_column(default=list)
    asset_id: Mapped[str | None] = mapped_column(String(2048))
    field: Mapped[str | None] = mapped_column(String(64))


class AssetRow(Base):
    """One cloud resource, whatever its configuration was at a given time."""

    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(2048), unique=True)
    provider: Mapped[str] = mapped_column(String(8))
    type: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class AssetVersion(Base):
    """A configuration of an asset. Unchanged configurations are shared between scans."""

    __tablename__ = "asset_versions"
    __table_args__ = (UniqueConstraint("asset_pk", "digest"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_pk: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    digest: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(512))
    account_id: Mapped[str] = mapped_column(String(64))
    region: Mapped[str] = mapped_column(String(64))
    tags: Mapped[dict[str, Any]] = mapped_column(default=dict)
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)
    unknown: Mapped[dict[str, Any]] = mapped_column(default=dict)
    asset: Mapped[AssetRow] = relationship(lazy="joined")


class ScanAsset(Base):
    """Which version of which asset a scan saw, and how the analysis rates it."""

    __tablename__ = "scan_assets"
    __table_args__ = (Index("ix_scan_assets_scan_id_risk", "scan_id", "risk"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    version_id: Mapped[int] = mapped_column(ForeignKey("asset_versions.id"), index=True)
    position: Mapped[int]  # keeps the snapshot's order, so that analysis stays deterministic
    risk: Mapped[int] = mapped_column(default=0)
    severity: Mapped[str] = mapped_column(String(16), default="informational")
    sensitivity: Mapped[str] = mapped_column(String(16), default="medium")
    sensitivity_source: Mapped[str] = mapped_column(String(200), default="")
    environment: Mapped[str] = mapped_column(String(16), default="unknown")
    path_count: Mapped[int] = mapped_column(default=0)
    version: Mapped[AssetVersion] = relationship(lazy="joined")


class AssetOverride(Base):
    __tablename__ = "asset_overrides"
    asset_id: Mapped[str] = mapped_column(String(2048), primary_key=True)
    sensitivity: Mapped[str | None] = mapped_column(String(16))
    criticality: Mapped[str | None] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


# -- results ------------------------------------------------------------------------


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_scan_id_status_risk", "scan_id", "status", "risk"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(32), index=True)  # same problem in every scan
    check_id: Mapped[str] = mapped_column(String(64), index=True)
    asset_id: Mapped[str] = mapped_column(String(2048), index=True)
    account_id: Mapped[str] = mapped_column(String(64))
    region: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(16))
    risk: Mapped[int] = mapped_column(default=0)
    message: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)


class ExternalFindingRow(Base):
    """Latest import of a scanner result, linked to the newest scan of the same accounts."""

    __tablename__ = "external_findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(32), unique=True)
    source: Mapped[str] = mapped_column(String(16), index=True)
    source_version: Mapped[str] = mapped_column(String(40))
    check_id: Mapped[str] = mapped_column(String(200))
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(16))
    account_id: Mapped[str] = mapped_column(String(100), index=True)
    region: Mapped[str] = mapped_column(String(60))
    resource_id: Mapped[str] = mapped_column(String(2048))
    resource_type: Mapped[str] = mapped_column(String(200))
    message: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    reference: Mapped[str] = mapped_column(String(500))
    observed_at: Mapped[str | None] = mapped_column(String(40))
    muted: Mapped[bool] = mapped_column(Boolean, default=False)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    imported_at: Mapped[datetime] = mapped_column(default=utcnow)
    imported_by: Mapped[str] = mapped_column(String(64))
    # Result of the correlation with the newest scan
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), index=True)
    asset_id: Mapped[str | None] = mapped_column(String(2048))
    native_check: Mapped[str | None] = mapped_column(String(64))
    relation: Mapped[str] = mapped_column(String(16), default="unmatched")
    raises_risk: Mapped[bool] = mapped_column(Boolean, default=False)


class GraphNodeRow(Base):
    __tablename__ = "graph_nodes"
    __table_args__ = (UniqueConstraint("scan_id", "node_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    node_id: Mapped[str] = mapped_column(String(2100))
    type: Mapped[str] = mapped_column(String(32))
    label: Mapped[str] = mapped_column(String(512))
    account_id: Mapped[str] = mapped_column(String(64))
    region: Mapped[str] = mapped_column(String(64))
    asset_id: Mapped[str | None] = mapped_column(String(2048))
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)


class GraphEdgeRow(Base):
    __tablename__ = "graph_edges"
    __table_args__ = (UniqueConstraint("scan_id", "edge_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    edge_id: Mapped[str] = mapped_column(String(16))
    source: Mapped[str] = mapped_column(String(2100))
    target: Mapped[str] = mapped_column(String(2100))
    type: Mapped[str] = mapped_column(String(32), index=True)
    assurance: Mapped[str] = mapped_column(String(16))
    technique: Mapped[str] = mapped_column(String(64))
    summary: Mapped[str] = mapped_column(Text)
    traversable: Mapped[bool] = mapped_column(Boolean)
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)  # evidence, permissions, fixes, ...


class BlockedStepRow(Base):
    """A step that a guardrail stops. Explains why something is *not* a path."""

    __tablename__ = "blocked_steps"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(2100))
    target: Mapped[str] = mapped_column(String(2100))
    type: Mapped[str] = mapped_column(String(32))
    control: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text)


class AttackPathRow(Base):
    __tablename__ = "attack_paths"
    __table_args__ = (
        UniqueConstraint("scan_id", "key"),
        Index("ix_attack_paths_scan_id_risk", "scan_id", "risk"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(16), index=True)  # same route in every scan
    title: Mapped[str] = mapped_column(Text)
    start_node: Mapped[str] = mapped_column(String(2100))
    target_node: Mapped[str] = mapped_column(String(2100))
    assurance: Mapped[str] = mapped_column(String(16))
    risk: Mapped[int]
    severity: Mapped[str] = mapped_column(String(16))
    start_condition: Mapped[str] = mapped_column(Text)
    impact: Mapped[str] = mapped_column(Text)
    affected: Mapped[list[Any]] = mapped_column(default=list)
    steps: Mapped[list[PathStepRow]] = relationship(
        order_by="PathStepRow.position", cascade="all, delete-orphan"
    )


class PathStepRow(Base):
    __tablename__ = "path_steps"
    __table_args__ = (UniqueConstraint("path_id", "position"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    path_id: Mapped[int] = mapped_column(ForeignKey("attack_paths.id", ondelete="CASCADE"))
    position: Mapped[int]
    edge_id: Mapped[str] = mapped_column(String(16))
    alternatives: Mapped[list[Any]] = mapped_column(default=list)  # ids of parallel edges


class RiskScoreRow(Base):
    """The factor breakdown behind every score."""

    __tablename__ = "risk_scores"
    __table_args__ = (UniqueConstraint("scan_id", "subject_type", "subject"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    subject_type: Mapped[str] = mapped_column(String(8))  # path, finding, asset
    subject: Mapped[str] = mapped_column(String(2048))  # path key, finding fingerprint, asset id
    score: Mapped[int]
    severity: Mapped[str] = mapped_column(String(16))
    factors: Mapped[list[Any]] = mapped_column(default=list)


# -- work ---------------------------------------------------------------------------


class RemediationItem(Base):
    __tablename__ = "remediation_items"
    __table_args__ = (UniqueConstraint("scope", "kind", "key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scope: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(8))  # finding or path
    key: Mapped[str] = mapped_column(String(32))  # finding fingerprint or path key
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))
    risk: Mapped[int] = mapped_column(default=0)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    assignee: Mapped[str] = mapped_column(String(64), default="")
    accepted_until: Mapped[datetime | None]
    # Only scans newer than this one can confirm or contradict the current status.
    seen_scan_id: Mapped[int] = mapped_column(default=0)
    confirmed_scan_id: Mapped[int | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"))
    confirmed_at: Mapped[datetime | None]
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    events: Mapped[list[RemediationEvent]] = relationship(
        order_by="RemediationEvent.id", cascade="all, delete-orphan"
    )


class RemediationEvent(Base):
    __tablename__ = "remediation_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("remediation_items.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(default=utcnow)
    actor: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(Text, default="")
