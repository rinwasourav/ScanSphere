"""Authorized target, ownership verification, scan-readiness, and written-permission endpoints."""

from __future__ import annotations

from datetime import timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from webscanner.scope import ScopePolicy, ScopeViolationError, normalize_host

from ...core.config import Settings, get_settings
from ...core.permissions import (
    ADMIN_ROLES,
    READ_ROLES,
    WRITE_ROLES,
    get_org_membership,
    require_verified_user,
    user_org_ids,
)
from ...core.security import generate_verification_token, utcnow
from ...database.session import get_db
from ...models.project import AuthorizationRecord, Project, Target
from ...models.user import User
from ...schemas.project import (
    AuthorizationCreate,
    AuthorizationOut,
    ScanReadinessOut,
    TargetCreate,
    TargetOut,
    TargetVerificationOut,
    VerificationChallengeOut,
)
from ...services.audit import record_audit_event
from ...services.target_verification import (
    CHALLENGE_DNS_PREFIX,
    CHALLENGE_HTTP_PATH,
    evaluate_scan_eligibility,
    get_target_verifier,
)

router = APIRouter(prefix="/targets", tags=["targets"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _build_challenge(target: Target) -> VerificationChallengeOut:
    return VerificationChallengeOut(
        method=target.verification_method,
        token=target.verification_token,
        dns_record_name=f"{CHALLENGE_DNS_PREFIX}.{target.hostname}",
        dns_record_value=target.verification_token,
        http_file_path=CHALLENGE_HTTP_PATH,
        http_file_content=target.verification_token,
    )


def _to_target_out(target: Target, *, include_challenge: bool = False) -> TargetOut:
    out = TargetOut.model_validate(target)
    if include_challenge:
        out.challenge = _build_challenge(target)
    return out


@router.post("", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
def create_target(
    payload: TargetCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
    settings: Settings = Depends(get_settings),
) -> TargetOut:
    project = db.get(Project, payload.project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    get_org_membership(db, current_user, project.organization_id, allowed_roles=WRITE_ROLES)

    try:
        policy = ScopePolicy.from_target(
            payload.base_url,
            allow_subdomains=payload.allow_subdomains,
            path_prefix=payload.path_prefix,
            allow_private_ips=settings.allow_private_targets,
        )
        policy.validate_url(payload.base_url, resolve_dns=False)
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid or disallowed target URL: {exc}",
        ) from exc

    parsed = urlparse(payload.base_url)
    hostname = normalize_host(parsed.hostname or "")
    norm_prefix = (
        payload.path_prefix if payload.path_prefix.startswith("/") else f"/{payload.path_prefix}"
    )

    target = Target(
        organization_id=project.organization_id,
        project_id=project.id,
        name=payload.name.strip(),
        base_url=payload.base_url.strip(),
        hostname=hostname,
        allow_subdomains=payload.allow_subdomains,
        path_prefix=norm_prefix,
        verification_method=payload.verification_method,
        verification_token=generate_verification_token(),
        verification_status="pending",
        status="pending_verification",
    )
    db.add(target)
    db.flush()

    record_audit_event(
        db,
        action="target.created",
        organization_id=target.organization_id,
        actor_id=current_user.id,
        resource_type="target",
        resource_id=target.id,
        ip_address=_client_ip(request),
        details={"hostname": target.hostname, "base_url": target.base_url},
    )
    db.commit()
    db.refresh(target)
    return _to_target_out(target, include_challenge=True)


@router.get("", response_model=list[TargetOut])
def list_targets(
    project_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[TargetOut]:
    if project_id is not None:
        project = db.get(Project, project_id)
        if project is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
        get_org_membership(db, current_user, project.organization_id, allowed_roles=READ_ROLES)
        stmt = select(Target).where(Target.project_id == project_id)
    elif current_user.is_super_admin:
        stmt = select(Target)
    else:
        org_ids = user_org_ids(db, current_user)
        if not org_ids:
            return []
        stmt = select(Target).where(Target.organization_id.in_(org_ids))

    rows = db.scalars(
        stmt.order_by(Target.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return [_to_target_out(t, include_challenge=False) for t in rows]


@router.get("/{target_id}", response_model=TargetOut)
def get_target(
    target_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> TargetOut:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    membership = get_org_membership(db, current_user, target.organization_id, allowed_roles=READ_ROLES)
    include_challenge = membership.role in WRITE_ROLES
    return _to_target_out(target, include_challenge=include_challenge)


@router.get("/{target_id}/challenge", response_model=VerificationChallengeOut)
def get_target_challenge(
    target_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> VerificationChallengeOut:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    get_org_membership(db, current_user, target.organization_id, allowed_roles=WRITE_ROLES)
    return _build_challenge(target)


@router.post("/{target_id}/verify", response_model=TargetVerificationOut)
def verify_target_ownership(
    target_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
    settings: Settings = Depends(get_settings),
    verifiers: dict = Depends(get_target_verifier),
) -> TargetVerificationOut:
    """Executes DNS TXT or HTTP-file proof verification; updates status only on success."""
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    get_org_membership(db, current_user, target.organization_id, allowed_roles=WRITE_ROLES)

    if target.verification_method == "dns_txt":
        result = verifiers["dns_txt"](target.hostname, target.verification_token)
    elif target.verification_method == "http_file":
        policy = ScopePolicy.from_target(
            target.base_url,
            allow_subdomains=False,
            path_prefix="/",
            allow_private_ips=settings.allow_private_targets,
        )
        result = verifiers["http_file"](
            target.base_url,
            target.verification_token,
            scope_policy=policy,
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported verification method '{target.verification_method}'.",
        )

    if not result.verified:
        record_audit_event(
            db,
            action="target.verification_failed",
            organization_id=target.organization_id,
            actor_id=current_user.id,
            resource_type="target",
            resource_id=target.id,
            ip_address=_client_ip(request),
            details={"method": result.method, "reason": result.detail},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result.detail,
        )

    now = utcnow()
    target.verification_status = "verified"
    target.verified_at = now
    target.status = "verified"

    record_audit_event(
        db,
        action="target.verified",
        organization_id=target.organization_id,
        actor_id=current_user.id,
        resource_type="target",
        resource_id=target.id,
        ip_address=_client_ip(request),
        details={"method": result.method, "hostname": target.hostname},
    )
    db.commit()
    db.refresh(target)
    return TargetVerificationOut(
        verified=True,
        method=result.method,
        verification_status=target.verification_status,
        verified_at=target.verified_at,
        detail=result.detail,
    )


@router.get("/{target_id}/scan-readiness", response_model=ScanReadinessOut)
def get_scan_readiness(
    target_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> ScanReadinessOut:
    """Checks both ownership verification AND active written authorization before scanning."""
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    get_org_membership(db, current_user, target.organization_id, allowed_roles=READ_ROLES)

    eligible, ownership_verified, has_auth, reasons = evaluate_scan_eligibility(db, target)
    return ScanReadinessOut(
        target_id=target.id,
        eligible=eligible,
        ownership_verified=ownership_verified,
        has_active_authorization=has_auth,
        reasons=reasons,
    )


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def delete_target(
    target_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> Response:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    get_org_membership(db, current_user, target.organization_id, allowed_roles=ADMIN_ROLES)
    org_id = target.organization_id
    db.delete(target)
    record_audit_event(
        db,
        action="target.deleted",
        organization_id=org_id,
        actor_id=current_user.id,
        resource_type="target",
        resource_id=target_id,
        ip_address=_client_ip(request),
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{target_id}/authorizations",
    response_model=AuthorizationOut,
    status_code=status.HTTP_201_CREATED,
)
def record_authorization(
    target_id: str,
    payload: AuthorizationCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> AuthorizationOut:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    get_org_membership(db, current_user, target.organization_id, allowed_roles=ADMIN_ROLES)

    if not payload.attested_permission:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit permission attestation is required.",
        )

    expires_at = (
        payload.expires_at
        if payload.expires_at.tzinfo is not None
        else payload.expires_at.replace(tzinfo=timezone.utc)
    )
    if expires_at <= utcnow():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization expiration date must be in the future.",
        )

    auth_record = AuthorizationRecord(
        organization_id=target.organization_id,
        target_id=target.id,
        approved_by_id=current_user.id,
        approver_name=payload.approver_name.strip(),
        scope_notes=payload.scope_notes.strip(),
        rules_of_engagement=payload.rules_of_engagement.strip(),
        reference_document=payload.reference_document.strip(),
        attested_permission=True,
        expires_at=expires_at,
    )
    db.add(auth_record)
    db.flush()

    record_audit_event(
        db,
        action="target.authorization_recorded",
        organization_id=target.organization_id,
        actor_id=current_user.id,
        resource_type="authorization",
        resource_id=auth_record.id,
        ip_address=_client_ip(request),
        details={"target_id": target.id, "expires_at": expires_at.isoformat()},
    )
    db.commit()
    db.refresh(auth_record)
    return AuthorizationOut.model_validate(auth_record)


@router.get("/{target_id}/authorizations", response_model=list[AuthorizationOut])
def list_authorizations(
    target_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[AuthorizationOut]:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    get_org_membership(db, current_user, target.organization_id, allowed_roles=READ_ROLES)

    rows = db.scalars(
        select(AuthorizationRecord)
        .where(AuthorizationRecord.target_id == target.id)
        .order_by(AuthorizationRecord.created_at.desc())
    ).all()
    return [AuthorizationOut.model_validate(r) for r in rows]
