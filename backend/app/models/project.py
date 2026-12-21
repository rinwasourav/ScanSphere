"""Project, authorized target, and written authorization ORM models.

Includes composite unique constraints and composite foreign keys so the
database itself prevents cross-organization mismatches between organizations,
projects, targets, and authorization records.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database.base import Base

if TYPE_CHECKING:
    from .organization import Organization


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_projects_id_org"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    organization: Mapped[Organization] = relationship(back_populates="projects")
    targets: Mapped[list[Target]] = relationship(
        back_populates="project",
        cascade="all, delete-orphan",
        foreign_keys="Target.project_id",
    )


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_targets_id_org"),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            name="fk_targets_project_org_consistency",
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
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    allow_subdomains: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    path_prefix: Mapped[str] = mapped_column(String(255), default="/", nullable=False)
    verification_method: Mapped[str] = mapped_column(
        String(32), default="dns_txt", nullable=False
    )
    verification_token: Mapped[str] = mapped_column(String(128), nullable=False)
    verification_status: Mapped[str] = mapped_column(
        String(32), default="pending", nullable=False
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending_verification", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    project: Mapped[Project] = relationship(
        back_populates="targets",
        foreign_keys=[project_id],
        overlaps="authorizations,target",
    )
    authorizations: Mapped[list[AuthorizationRecord]] = relationship(
        back_populates="target",
        cascade="all, delete-orphan",
        foreign_keys="AuthorizationRecord.target_id",
        overlaps="project,targets",
    )


class AuthorizationRecord(Base):
    """Written permission & rules of engagement, separate from domain ownership proof."""

    __tablename__ = "authorizations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["target_id", "organization_id"],
            ["targets.id", "targets.organization_id"],
            name="fk_authorizations_target_org_consistency",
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
    target_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    approved_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approver_name: Mapped[str] = mapped_column(String(150), nullable=False)
    scope_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    rules_of_engagement: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reference_document: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    attested_permission: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    target: Mapped[Target] = relationship(
        back_populates="authorizations",
        foreign_keys=[target_id],
        overlaps="project,targets",
    )
