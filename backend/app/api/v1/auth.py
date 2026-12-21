"""Authentication endpoints: register, verify email, login, atomic refresh, logout, and me."""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ...core.config import Settings, get_settings
from ...core.permissions import Role, get_current_user
from ...core.rate_limit import SlidingWindowRateLimiter, get_rate_limiter
from ...core.security import (
    create_access_token,
    generate_email_verification_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    password_needs_rehash,
    utcnow,
    verify_dummy_password,
    verify_password,
)
from ...database.session import get_db
from ...models.organization import Membership, Organization
from ...models.user import (
    EmailVerificationToken,
    RefreshSession,
    RevokedAccessToken,
    User,
)
from ...schemas.auth import (
    LoginRequest,
    LogoutRequest,
    MembershipSummary,
    MessageResponse,
    RefreshRequest,
    RegisterRequest,
    ResendVerificationRequest,
    TokenResponse,
    UserMeOut,
    UserOut,
    VerifyEmailRequest,
)
from ...services.audit import record_audit_event
from ...services.email import EmailMessage, EmailSender, get_email_sender

router = APIRouter(prefix="/auth", tags=["authentication"])

_GENERIC_LOGIN_ERROR = "Invalid email or password."
_GENERIC_RESEND_MESSAGE = (
    "If an unverified account exists for that email, a verification message has been sent."
)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _slugify(value: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-") or "org"
    return f"{base}-{secrets.token_hex(4)}"


def _enforce_rate_limit(
    limiter: SlidingWindowRateLimiter,
    key: str,
    *,
    limit: int,
    window_seconds: int,
) -> None:
    result = limiter.check(key, limit=limit, window_seconds=window_seconds)
    if not result.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please try again later.",
            headers={"Retry-After": str(result.retry_after)},
        )


def _issue_verification_email(
    db: Session,
    user: User,
    settings: Settings,
    email_sender: EmailSender,
) -> None:
    """Invalidates previous unused tokens, stores only a SHA-256 hash, and sends email."""
    now = utcnow()
    db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.user_id == user.id,
            EmailVerificationToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    raw_token = generate_email_verification_token()
    expires_at = now + timedelta(hours=settings.email_verification_expire_hours)
    db.add(
        EmailVerificationToken(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            expires_at=expires_at,
        )
    )
    verify_url = f"{settings.frontend_base_url.rstrip('/')}/verify-email?token={raw_token}"
    email_sender.send(
        EmailMessage(
            to=user.email,
            subject="Verify your ScanSphere email address",
            text_body=(
                f"Welcome to ScanSphere!\n\n"
                f"Verify your email address by visiting:\n{verify_url}\n\n"
                f"This link expires in {settings.email_verification_expire_hours} hours "
                f"and can only be used once."
            ),
            metadata={"purpose": "email_verification", "token": raw_token},
        )
    )


def _issue_tokens(
    db: Session,
    user: User,
    settings: Settings,
    *,
    family_id: str | None = None,
) -> tuple[TokenResponse, RefreshSession]:
    access_token, expires_in, _jti = create_access_token(
        user.id, settings, token_version=user.token_version
    )
    raw_refresh = generate_refresh_token()
    session_row = RefreshSession(
        user_id=user.id,
        token_hash=hash_token(raw_refresh),
        family_id=family_id or str(uuid.uuid4()),
        expires_at=utcnow() + timedelta(days=settings.refresh_token_expire_days),
    )
    db.add(session_row)
    db.flush()
    return (
        TokenResponse(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_in=expires_in,
        ),
        session_row,
    )


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    email_sender: EmailSender = Depends(get_email_sender),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> UserOut:
    _enforce_rate_limit(
        limiter,
        f"register_ip:{_client_ip(request)}",
        limit=settings.login_rate_limit_per_ip,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    normalized_email = payload.email.strip().lower()
    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=normalized_email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        email_verified=False,
    )
    db.add(user)
    db.flush()

    org_name = (
        payload.organization_name.strip()
        if payload.organization_name
        else f"{user.full_name or normalized_email.split('@', 1)[0]}'s Organization"
    )
    org = Organization(name=org_name, slug=_slugify(org_name))
    db.add(org)
    db.flush()

    db.add(
        Membership(
            user_id=user.id,
            organization_id=org.id,
            role=Role.ORG_ADMIN.value,
        )
    )
    _issue_verification_email(db, user, settings, email_sender)

    record_audit_event(
        db,
        action="auth.register",
        organization_id=org.id,
        actor_id=user.id,
        resource_type="user",
        resource_id=user.id,
        ip_address=_client_ip(request),
        details={"email": normalized_email, "organization_name": org_name},
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.post("/verify-email", response_model=MessageResponse)
def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> MessageResponse:
    _enforce_rate_limit(
        limiter,
        f"verify_ip:{_client_ip(request)}",
        limit=settings.verification_rate_limit_per_ip,
        window_seconds=settings.verification_rate_limit_window_seconds,
    )
    now = utcnow()
    token_digest = hash_token(payload.token)
    token_row = db.scalar(
        select(EmailVerificationToken).where(
            EmailVerificationToken.token_hash == token_digest
        )
    )
    if token_row is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token.",
        )

    # Atomic single-use consumption prevents concurrent double-verification.
    consumed = db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.id == token_row.id,
            EmailVerificationToken.used_at.is_(None),
            EmailVerificationToken.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if consumed.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token.",
        )

    user = db.get(User, token_row.user_id)
    if user is None or not user.is_active:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification token.",
        )

    user.email_verified = True
    # Invalidate any remaining unused verification tokens for this user.
    db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.user_id == user.id,
            EmailVerificationToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    record_audit_event(
        db,
        action="auth.email_verified",
        actor_id=user.id,
        resource_type="user",
        resource_id=user.id,
        ip_address=_client_ip(request),
    )
    db.commit()
    return MessageResponse(message="Email verified successfully.")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    email_sender: EmailSender = Depends(get_email_sender),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> MessageResponse:
    ip = _client_ip(request)
    normalized_email = payload.email.strip().lower()
    _enforce_rate_limit(
        limiter,
        f"resend_ip:{ip}",
        limit=settings.verification_rate_limit_per_ip,
        window_seconds=settings.verification_rate_limit_window_seconds,
    )
    _enforce_rate_limit(
        limiter,
        f"resend_email:{normalized_email}",
        limit=5,
        window_seconds=settings.verification_rate_limit_window_seconds,
    )

    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is not None and user.is_active and not user.email_verified:
        _issue_verification_email(db, user, settings, email_sender)
        record_audit_event(
            db,
            action="auth.verification_resent",
            actor_id=user.id,
            resource_type="user",
            resource_id=user.id,
            ip_address=ip,
        )
        db.commit()
    # Always return identical response to avoid email enumeration.
    return MessageResponse(message=_GENERIC_RESEND_MESSAGE)


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
) -> TokenResponse:
    ip = _client_ip(request)
    normalized_email = payload.email.strip().lower()

    _enforce_rate_limit(
        limiter,
        f"login_ip:{ip}",
        limit=settings.login_rate_limit_per_ip,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    _enforce_rate_limit(
        limiter,
        f"login_email:{normalized_email}",
        limit=settings.login_rate_limit_per_email,
        window_seconds=settings.login_rate_limit_window_seconds,
    )

    user = db.scalar(select(User).where(User.email == normalized_email))
    now = utcnow()

    if user is None:
        verify_dummy_password(payload.password)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_GENERIC_LOGIN_ERROR,
        )

    # Return identical 401 + Argon2id work for locked/inactive accounts (prevents enumeration).
    locked_until = _ensure_utc(user.locked_until)
    if locked_until is not None and locked_until > now:
        verify_dummy_password(payload.password)
        record_audit_event(
            db,
            action="auth.login_blocked_lockout",
            actor_id=user.id,
            resource_type="user",
            resource_id=user.id,
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_GENERIC_LOGIN_ERROR,
        )

    if not user.is_active or not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
        record_audit_event(
            db,
            action="auth.login_failed",
            actor_id=user.id,
            resource_type="user",
            resource_id=user.id,
            ip_address=ip,
            details={"failed_attempts": user.failed_login_attempts},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_GENERIC_LOGIN_ERROR,
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    tokens, _ = _issue_tokens(db, user, settings)
    record_audit_event(
        db,
        action="auth.login",
        actor_id=user.id,
        resource_type="user",
        resource_id=user.id,
        ip_address=ip,
    )
    db.commit()
    return tokens


@router.post("/refresh", response_model=TokenResponse)
def refresh_tokens(
    payload: RefreshRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    now = utcnow()
    token_digest = hash_token(payload.refresh_token)
    # Row-level lock on PostgreSQL; atomic conditional UPDATE guarantees single-winner on SQLite too.
    stored = db.scalar(
        select(RefreshSession)
        .where(RefreshSession.token_hash == token_digest)
        .with_for_update()
    )
    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    # Atomically claim & revoke the refresh token so concurrent requests cannot both succeed.
    claim = db.execute(
        update(RefreshSession)
        .where(
            RefreshSession.id == stored.id,
            RefreshSession.revoked_at.is_(None),
            RefreshSession.expires_at > now,
        )
        .values(revoked_at=now)
        .execution_options(synchronize_session=False)
    )
    if claim.rowcount != 1:
        # Either an already-revoked token was replayed, a concurrent request won, or it expired.
        db.execute(
            update(RefreshSession)
            .where(
                RefreshSession.family_id == stored.family_id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        record_audit_event(
            db,
            action="auth.refresh_reuse_detected",
            actor_id=stored.user_id,
            resource_type="refresh_session",
            resource_id=stored.id,
            ip_address=_client_ip(request),
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked or expired.",
        )

    user = db.get(User, stored.user_id)
    if user is None or not user.is_active:
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive.",
        )

    new_tokens, new_session = _issue_tokens(db, user, settings, family_id=stored.family_id)
    db.execute(
        update(RefreshSession)
        .where(RefreshSession.id == stored.id)
        .values(replaced_by_id=new_session.id)
    )
    db.commit()
    return new_tokens


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def logout(
    payload: LogoutRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    now = utcnow()
    token_payload = getattr(request.state, "access_token_payload", {})
    jti = token_payload.get("jti")
    exp_ts = token_payload.get("exp")
    if jti and exp_ts and db.get(RevokedAccessToken, jti) is None:
        db.add(
            RevokedAccessToken(
                jti=jti,
                user_id=current_user.id,
                expires_at=datetime.fromtimestamp(int(exp_ts), tz=timezone.utc),
                revoked_at=now,
            )
        )

    if payload.all_sessions:
        current_user.token_version += 1
        db.execute(
            update(RefreshSession)
            .where(
                RefreshSession.user_id == current_user.id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        record_audit_event(
            db,
            action="auth.logout_all",
            actor_id=current_user.id,
            resource_type="user",
            resource_id=current_user.id,
            ip_address=_client_ip(request),
        )
    elif payload.refresh_token:
        token_digest = hash_token(payload.refresh_token)
        stored = db.scalar(
            select(RefreshSession).where(
                RefreshSession.token_hash == token_digest,
                RefreshSession.user_id == current_user.id,
            )
        )
        if stored is not None and stored.revoked_at is None:
            stored.revoked_at = now
            record_audit_event(
                db,
                action="auth.logout",
                actor_id=current_user.id,
                resource_type="refresh_session",
                resource_id=stored.id,
                ip_address=_client_ip(request),
            )
    else:
        record_audit_event(
            db,
            action="auth.logout",
            actor_id=current_user.id,
            resource_type="user",
            resource_id=current_user.id,
            ip_address=_client_ip(request),
        )

    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserMeOut)
def get_me(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserMeOut:
    rows = db.execute(
        select(Membership, Organization)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(Membership.user_id == current_user.id)
    ).all()
    summaries = [
        MembershipSummary(
            organization_id=org.id,
            organization_name=org.name,
            role=membership.role,
        )
        for membership, org in rows
    ]
    return UserMeOut(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        is_active=current_user.is_active,
        email_verified=current_user.email_verified,
        created_at=current_user.created_at,
        last_login_at=current_user.last_login_at,
        memberships=summaries,
    )
