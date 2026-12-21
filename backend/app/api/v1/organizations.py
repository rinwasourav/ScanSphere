"""Organization, team membership, and audit-log endpoints."""

from __future__ import annotations

import re
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core.permissions import (
    ADMIN_ROLES,
    READ_ROLES,
    Role,
    get_org_membership,
    require_verified_user,
)
from ...database.session import get_db
from ...models.audit import AuditLog
from ...models.organization import Membership, Organization
from ...models.user import User
from ...schemas.organization import (
    AuditLogOut,
    MembershipAddRequest,
    MembershipOut,
    MembershipUpdateRequest,
    OrganizationCreate,
    OrganizationOut,
)
from ...services.audit import record_audit_event

router = APIRouter(prefix="/organizations", tags=["organizations"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _slugify(value: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-") or "org"
    return f"{base}-{secrets.token_hex(4)}"


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> OrganizationOut:
    org = Organization(name=payload.name.strip(), slug=_slugify(payload.name))
    db.add(org)
    db.flush()

    membership = Membership(
        user_id=current_user.id,
        organization_id=org.id,
        role=Role.ORG_ADMIN.value,
    )
    db.add(membership)
    record_audit_event(
        db,
        action="org.created",
        organization_id=org.id,
        actor_id=current_user.id,
        resource_type="organization",
        resource_id=org.id,
        ip_address=_client_ip(request),
        details={"name": org.name},
    )
    db.commit()
    db.refresh(org)
    return OrganizationOut.model_validate(org)


@router.get("", response_model=list[OrganizationOut])
def list_organizations(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[OrganizationOut]:
    if current_user.is_super_admin:
        orgs = db.scalars(select(Organization).order_by(Organization.created_at.desc())).all()
    else:
        orgs = db.scalars(
            select(Organization)
            .join(Membership, Membership.organization_id == Organization.id)
            .where(Membership.user_id == current_user.id)
            .order_by(Organization.created_at.desc())
        ).all()
    return [OrganizationOut.model_validate(o) for o in orgs]


@router.get("/{organization_id}/members", response_model=list[MembershipOut])
def list_members(
    organization_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[MembershipOut]:
    get_org_membership(db, current_user, organization_id, allowed_roles=READ_ROLES)
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == organization_id)
        .order_by(Membership.created_at.asc())
    ).all()
    return [
        MembershipOut(
            id=m.id,
            user_id=u.id,
            email=u.email,
            full_name=u.full_name,
            organization_id=m.organization_id,
            role=m.role,
            created_at=m.created_at,
        )
        for m, u in rows
    ]


@router.post(
    "/{organization_id}/members",
    response_model=MembershipOut,
    status_code=status.HTTP_201_CREATED,
)
def add_member(
    organization_id: str,
    payload: MembershipAddRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> MembershipOut:
    get_org_membership(db, current_user, organization_id, allowed_roles=ADMIN_ROLES)
    if payload.role == Role.SUPER_ADMIN and not current_user.is_super_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can assign the super_admin role.",
        )

    target_user = db.scalar(select(User).where(User.email == payload.email.strip().lower()))
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    existing = db.scalar(
        select(Membership).where(
            Membership.user_id == target_user.id,
            Membership.organization_id == organization_id,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this organization.",
        )

    membership = Membership(
        user_id=target_user.id,
        organization_id=organization_id,
        role=payload.role.value,
    )
    db.add(membership)
    db.flush()

    record_audit_event(
        db,
        action="org.member_added",
        organization_id=organization_id,
        actor_id=current_user.id,
        resource_type="membership",
        resource_id=membership.id,
        ip_address=_client_ip(request),
        details={"target_user_id": target_user.id, "role": membership.role},
    )
    db.commit()
    db.refresh(membership)
    return MembershipOut(
        id=membership.id,
        user_id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        organization_id=membership.organization_id,
        role=membership.role,
        created_at=membership.created_at,
    )


@router.patch("/{organization_id}/members/{membership_id}", response_model=MembershipOut)
def update_member_role(
    organization_id: str,
    membership_id: str,
    payload: MembershipUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> MembershipOut:
    get_org_membership(db, current_user, organization_id, allowed_roles=ADMIN_ROLES)
    if payload.role == Role.SUPER_ADMIN and not current_user.is_super_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can assign the super_admin role.",
        )

    membership = db.scalar(
        select(Membership).where(
            Membership.id == membership_id,
            Membership.organization_id == organization_id,
        )
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Membership not found.",
        )
    previous_role = membership.role
    membership.role = payload.role.value
    user = db.get(User, membership.user_id)
    assert user is not None

    record_audit_event(
        db,
        action="org.member_role_updated",
        organization_id=organization_id,
        actor_id=current_user.id,
        resource_type="membership",
        resource_id=membership.id,
        ip_address=_client_ip(request),
        details={"previous_role": previous_role, "new_role": membership.role},
    )
    db.commit()
    db.refresh(membership)
    return MembershipOut(
        id=membership.id,
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        organization_id=membership.organization_id,
        role=membership.role,
        created_at=membership.created_at,
    )


@router.get("/{organization_id}/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    organization_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[AuditLogOut]:
    get_org_membership(db, current_user, organization_id, allowed_roles=ADMIN_ROLES)
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.organization_id == organization_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [AuditLogOut.model_validate(r) for r in rows]
