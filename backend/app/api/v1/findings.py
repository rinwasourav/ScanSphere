"""Tenant-isolated finding listing, detail/evidence, and lifecycle management endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core.permissions import (
    READ_ROLES,
    WRITE_ROLES,
    get_org_membership,
    require_verified_user,
    user_org_ids,
)
from ...database.session import get_db
from ...models.scan import Evidence, Finding
from ...models.user import User
from ...schemas.scan import EvidenceOut, FindingDetailOut, FindingOut, FindingUpdate
from ...services.audit import record_audit_event

router = APIRouter(prefix="/findings", tags=["findings"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("", response_model=list[FindingOut])
def list_findings(
    project_id: str | None = Query(default=None),
    target_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    confidence: str | None = Query(default=None),
    lifecycle_status: str | None = Query(default=None),
    verification_status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[FindingOut]:
    if current_user.is_super_admin:
        stmt = select(Finding)
    else:
        org_ids = user_org_ids(db, current_user)
        if not org_ids:
            return []
        stmt = select(Finding).where(Finding.organization_id.in_(org_ids))

    if project_id is not None:
        stmt = stmt.where(Finding.project_id == project_id)
    if target_id is not None:
        stmt = stmt.where(Finding.target_id == target_id)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity.upper())
    if confidence is not None:
        stmt = stmt.where(Finding.confidence == confidence.lower())
    if lifecycle_status is not None:
        stmt = stmt.where(Finding.lifecycle_status == lifecycle_status.lower())
    if verification_status is not None:
        stmt = stmt.where(Finding.verification_status == verification_status.lower())

    rows = db.scalars(stmt.order_by(Finding.last_seen_at.desc()).limit(limit).offset(offset)).all()
    return [FindingOut.model_validate(f) for f in rows]


@router.get("/{finding_id}", response_model=FindingDetailOut)
def get_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> FindingDetailOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    get_org_membership(db, current_user, finding.organization_id, allowed_roles=READ_ROLES)

    evidence_rows = db.scalars(
        select(Evidence)
        .where(
            Evidence.finding_id == finding.id,
            Evidence.organization_id == finding.organization_id,
        )
        .order_by(Evidence.captured_at.desc())
    ).all()
    out = FindingDetailOut.model_validate(finding)
    out.evidence_items = [EvidenceOut.model_validate(e) for e in evidence_rows]
    return out


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> FindingOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    get_org_membership(db, current_user, finding.organization_id, allowed_roles=WRITE_ROLES)

    changes: dict[str, str] = {}
    if payload.lifecycle_status is not None:
        changes["previous_lifecycle"] = finding.lifecycle_status
        finding.lifecycle_status = payload.lifecycle_status
        changes["lifecycle_status"] = payload.lifecycle_status
        if payload.lifecycle_status == "fixed":
            finding.resolved_at = datetime.now(UTC)
        elif payload.lifecycle_status in ("new", "existing", "reopened"):
            finding.resolved_at = None

    if payload.verification_status is not None:
        changes["previous_verification"] = finding.verification_status
        finding.verification_status = payload.verification_status
        changes["verification_status"] = payload.verification_status

    if changes:
        record_audit_event(
            db,
            action="finding.updated",
            organization_id=finding.organization_id,
            actor_id=current_user.id,
            resource_type="finding",
            resource_id=finding.id,
            ip_address=_client_ip(request),
            details=changes,
        )
        db.commit()
        db.refresh(finding)

    return FindingOut.model_validate(finding)
