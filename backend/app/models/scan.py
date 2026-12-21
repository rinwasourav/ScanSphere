"""Scan orchestration, background job, finding, and sanitized evidence models."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database.base import Base

ACTIVE_SCAN_STATUSES = ("created", "queued", "running", "verifying", "cancelling")
TERMINAL_SCAN_STATUSES = ("completed", "failed", "cancelled")
ALL_SCAN_STATUSES = ACTIVE_SCAN_STATUSES + TERMINAL_SCAN_STATUSES

FINDING_LIFECYCLE_STATUSES = ("new", "existing", "fixed", "reopened", "accepted_risk")


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_scans_id_org"),
        UniqueConstraint(
            "organization_id", "idempotency_key", name="uq_scans_org_idempotency_key"
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            name="fk_scans_project_org_consistency",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["target_id", "organization_id"],
            ["targets.id", "targets.organization_id"],
            name="fk_scans_target_org_consistency",
            ondelete="CASCADE",
        ),
        # Enforce at most one active scan per target in PostgreSQL and SQLite.
        Index(
            "uq_scans_one_active_per_target",
            "target_id",
            unique=True,
            postgresql_where=text("status IN ('created', 'queued', 'running', 'verifying', 'cancelling')"),
            sqlite_where=text("status IN ('created', 'queued', 'running', 'verifying', 'cancelling')"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    project_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    target_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    created_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    profile: Mapped[str] = mapped_column(String(32), default="low_impact", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True, nullable=False)
    progress_pct: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    current_stage: Mapped[str] = mapped_column(String(64), default="queued", nullable=False)
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    pages_crawled: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    endpoints_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    requests_sent: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    cancel_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    jobs: Mapped[list[ScanJob]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        foreign_keys="ScanJob.scan_id",
        overlaps="scan",
    )


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            name="fk_scan_jobs_scan_org_consistency",
            ondelete="CASCADE",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    scan_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    celery_task_id: Mapped[str | None] = mapped_column(
        String(128), unique=True, index=True, nullable=True
    )
    worker_id: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    progress_pct: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    execution_metadata: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    scan: Mapped[Scan] = relationship(
        back_populates="jobs",
        foreign_keys=[scan_id],
        overlaps="jobs",
    )


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_findings_id_org"),
        UniqueConstraint("target_id", "fingerprint", name="uq_findings_target_fingerprint"),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            name="fk_findings_project_org_consistency",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["target_id", "organization_id"],
            ["targets.id", "targets.organization_id"],
            name="fk_findings_target_org_consistency",
            ondelete="CASCADE",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    project_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    target_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    first_scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    last_scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), index=True, nullable=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    vulnerability_type: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    endpoint: Mapped[str] = mapped_column(String(1024), nullable=False)
    http_method: Mapped[str] = mapped_column(String(16), nullable=False)
    parameter: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    lifecycle_status: Mapped[str] = mapped_column(
        String(32), default="new", index=True, nullable=False
    )
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(128), default="N/A", nullable=False)
    cvss_source: Mapped[str] = mapped_column(String(32), default="representative", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    curl_poc: Mapped[str] = mapped_column(Text, default="", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    evidence_items: Mapped[list[Evidence]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        foreign_keys="Evidence.finding_id",
        overlaps="finding",
    )


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["finding_id", "organization_id"],
            ["findings.id", "findings.organization_id"],
            name="fk_evidence_finding_org_consistency",
            ondelete="CASCADE",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    finding_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), index=True, nullable=True
    )
    evidence_type: Mapped[str] = mapped_column(String(64), default="http_proof", nullable=False)
    indicator: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    snippet: Mapped[str] = mapped_column(Text, default="", nullable=False)
    request_metadata: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    verification_method: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    finding: Mapped[Finding] = relationship(
        back_populates="evidence_items",
        foreign_keys=[finding_id],
        overlaps="evidence_items",
    )
