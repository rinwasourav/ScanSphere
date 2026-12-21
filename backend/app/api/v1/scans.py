"""Scan management endpoints: create, list, status, jobs, cancel, and scan findings."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from webscanner.scope import ScopePolicy, ScopeViolationError

from ...core.config import Settings, get_settings
from ...core.permissions import (
    READ_ROLES,
    WRITE_ROLES,
    get_org_membership,
    require_verified_user,
    user_org_ids,
)
from ...database.session import get_db
from ...models.project import Target
from ...models.scan import ACTIVE_SCAN_STATUSES, Finding, Scan, ScanJob
from ...models.user import User
from ...schemas.scan import FindingOut, ScanCancelOut, ScanCreate, ScanJobOut, ScanOut
from ...services.audit import record_audit_event
from ...services.scan_dispatch import ScanDispatcher, get_scan_dispatcher
from ...services.target_verification import evaluate_scan_eligibility

router = APIRouter(prefix="/scans", tags=["scans"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _clamp_scan_config(raw_config: dict, settings: Settings) -> dict:
    """Enforces server-side safety caps regardless of user-requested parameters."""
    return {
        "max_pages": min(int(raw_config.get("max_pages", 15)), settings.scan_max_allowed_pages),
        "max_requests": min(
            int(raw_config.get("max_requests", 300)), settings.scan_max_allowed_requests
        ),
        "max_duration": min(
            int(raw_config.get("max_duration", 600)), settings.scan_max_allowed_duration
        ),
        "threads": min(int(raw_config.get("threads", 3)), settings.scan_max_allowed_threads),
        "delay": max(float(raw_config.get("delay", 0.2)), settings.scan_min_request_delay),
        "render_js": bool(raw_config.get("render_js", False)),
    }


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreate,
    request: Request,
    response: Response,
    idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
    settings: Settings = Depends(get_settings),
    dispatcher: ScanDispatcher = Depends(get_scan_dispatcher),
) -> ScanOut:
    target = db.get(Target, payload.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    get_org_membership(db, current_user, target.organization_id, allowed_roles=WRITE_ROLES)

    effective_key = (idempotency_key_header or payload.idempotency_key or "").strip() or None
    if effective_key is not None:
        existing_idem = db.scalar(
            select(Scan).where(
                Scan.organization_id == target.organization_id,
                Scan.idempotency_key == effective_key,
            )
        )
        if existing_idem is not None:
            response.status_code = status.HTTP_200_OK
            return ScanOut.model_validate(existing_idem)

    # Revalidate target URL scope against deployment policy (cloud blocks private IPs).
    try:
        policy = ScopePolicy.from_target(
            target.base_url,
            allow_subdomains=target.allow_subdomains,
            path_prefix=target.path_prefix,
            allow_private_ips=settings.allow_private_targets,
        )
        policy.validate_url(target.base_url, resolve_dns=False)
    except ScopeViolationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Target violates scope policy: {exc}",
        ) from exc

    # Reject if ownership verification or active written authorization is missing/expired/revoked.
    eligible, _ownership_ok, _auth_ok, reasons = evaluate_scan_eligibility(db, target)
    if not eligible:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Scan not permitted: " + " ".join(reasons),
        )

    # Prevent duplicate active scans against the same target.
    active_scan = db.scalar(
        select(Scan).where(
            Scan.target_id == target.id,
            Scan.status.in_(ACTIVE_SCAN_STATUSES),
        )
    )
    if active_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active scan is already queued or running for this target.",
        )

    safe_config = _clamp_scan_config(payload.config.model_dump(), settings)
    scan = Scan(
        organization_id=target.organization_id,
        project_id=target.project_id,
        target_id=target.id,
        created_by_id=current_user.id,
        profile=payload.profile,
        status="queued",
        progress_pct=0,
        current_stage="queued",
        config=safe_config,
        idempotency_key=effective_key,
    )
    db.add(scan)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate active scan or idempotency key conflict.",
        ) from exc

    job = ScanJob(
        organization_id=target.organization_id,
        scan_id=scan.id,
        status="queued",
        attempt=1,
        max_retries=settings.scan_default_max_retries,
        progress_pct=0,
    )
    db.add(job)
    db.flush()

    record_audit_event(
        db,
        action="scan.created",
        organization_id=scan.organization_id,
        actor_id=current_user.id,
        resource_type="scan",
        resource_id=scan.id,
        ip_address=_client_ip(request),
        details={"target_id": target.id, "profile": scan.profile, "config": safe_config},
    )
    db.commit()

    # Dispatch after commit so the worker always observes the persisted Scan & ScanJob.
    try:
        task_id = dispatcher.enqueue(scan.id, job.id)
        if task_id:
            job.celery_task_id = task_id
            db.commit()
    except Exception as exc:
        now = datetime.now(UTC)
        scan.status = "failed"
        scan.current_stage = "dispatch_failed"
        scan.error_message = "Unable to enqueue scan job to background broker."
        scan.completed_at = now
        job.status = "failed"
        job.error_message = scan.error_message
        job.finished_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan queue is temporarily unavailable.",
        ) from exc

    db.refresh(scan)
    return ScanOut.model_validate(scan)


@router.get("", response_model=list[ScanOut])
def list_scans(
    project_id: str | None = Query(default=None),
    target_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[ScanOut]:
    if current_user.is_super_admin:
        stmt = select(Scan)
    else:
        org_ids = user_org_ids(db, current_user)
        if not org_ids:
            return []
        stmt = select(Scan).where(Scan.organization_id.in_(org_ids))

    if project_id is not None:
        stmt = stmt.where(Scan.project_id == project_id)
    if target_id is not None:
        stmt = stmt.where(Scan.target_id == target_id)
    if status_filter is not None:
        stmt = stmt.where(Scan.status == status_filter)

    rows = db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).all()
    return [ScanOut.model_validate(s) for s in rows]


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> ScanOut:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    get_org_membership(db, current_user, scan.organization_id, allowed_roles=READ_ROLES)
    return ScanOut.model_validate(scan)


@router.post("/{scan_id}/cancel", response_model=ScanCancelOut)
def cancel_scan(
    scan_id: str,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
    dispatcher: ScanDispatcher = Depends(get_scan_dispatcher),
) -> ScanCancelOut:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    get_org_membership(db, current_user, scan.organization_id, allowed_roles=WRITE_ROLES)

    if scan.status not in ACTIVE_SCAN_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan is already in terminal state '{scan.status}'.",
        )

    now = datetime.now(UTC)
    latest_job = db.scalar(
        select(ScanJob)
        .where(ScanJob.scan_id == scan.id)
        .order_by(ScanJob.created_at.desc())
    )
    celery_task_id = latest_job.celery_task_id if latest_job else None
    scan.cancel_requested_at = now

    if scan.status in ("created", "queued"):
        # Queued scan has not begun executing; safe to transition straight to cancelled.
        scan.status = "cancelled"
        scan.current_stage = "cancelled"
        scan.completed_at = now
        if latest_job is not None and latest_job.status == "queued":
            latest_job.status = "cancelled"
            latest_job.finished_at = now
        message = "Queued scan cancelled before execution."
    else:
        # Running/verifying scan must report 'cancelling' until worker confirms stop.
        scan.status = "cancelling"
        scan.current_stage = "cancelling"
        if latest_job is not None and latest_job.status == "running":
            latest_job.status = "cancelling"
        response.status_code = status.HTTP_202_ACCEPTED
        message = "Cancellation requested; awaiting worker confirmation."

    record_audit_event(
        db,
        action="scan.cancel_requested",
        organization_id=scan.organization_id,
        actor_id=current_user.id,
        resource_type="scan",
        resource_id=scan.id,
        ip_address=_client_ip(request),
        details={"resulting_status": scan.status},
    )
    db.commit()

    dispatcher.request_cancel(scan.id, celery_task_id)
    return ScanCancelOut(
        scan_id=scan.id,
        status=scan.status,
        cancel_requested_at=scan.cancel_requested_at,
        message=message,
    )


@router.get("/{scan_id}/jobs", response_model=list[ScanJobOut])
def list_scan_jobs(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[ScanJobOut]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    get_org_membership(db, current_user, scan.organization_id, allowed_roles=READ_ROLES)

    rows = db.scalars(
        select(ScanJob)
        .where(ScanJob.scan_id == scan.id, ScanJob.organization_id == scan.organization_id)
        .order_by(ScanJob.created_at.desc())
    ).all()
    return [ScanJobOut.model_validate(j) for j in rows]


@router.get("/{scan_id}/findings", response_model=list[FindingOut])
def list_scan_findings(
    scan_id: str,
    severity: str | None = Query(default=None),
    confidence: str | None = Query(default=None),
    lifecycle_status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_verified_user),
) -> list[FindingOut]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    get_org_membership(db, current_user, scan.organization_id, allowed_roles=READ_ROLES)

    stmt = select(Finding).where(
        Finding.organization_id == scan.organization_id,
        Finding.last_scan_id == scan.id,
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity.upper())
    if confidence is not None:
        stmt = stmt.where(Finding.confidence == confidence.lower())
    if lifecycle_status is not None:
        stmt = stmt.where(Finding.lifecycle_status == lifecycle_status.lower())

    rows = db.scalars(stmt.order_by(Finding.created_at.desc()).limit(limit).offset(offset)).all()
    return [FindingOut.model_validate(f) for f in rows]
