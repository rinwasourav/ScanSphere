"""Authentication endpoints: register, login, rotating refresh, logout, and me."""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ...core.config import Settings, get_settings
from ...core.permissions import Role, get_current_user
from ...core.security import (
    create_access_token,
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
from ...models.user import RefreshSession, User
from ...schemas.auth import (
    LoginRequest,
    LogoutRequest,
    MembershipSummary,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserMeOut,
    UserOut,
)
from ...services.audit import record_audit_event

router = APIRouter(prefix="/auth", tags=["authentication"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _ensure_utc(dt):
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _slugify(value: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-") or "org"
    return f"{base}-{secrets.token_hex(4)}"


def _issue_tokens(
    db: Session,
    user: User,
    settings: Settings,
    *,
    family_id: str | None = None,
) -> tuple[TokenResponse, RefreshSession]:
    access_token, expires_in = create_access_token(user.id, settings)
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
) -> UserOut:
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

    membership = Membership(
        user_id=user.id,
        organization_id=org.id,
        role=Role.ORG_ADMIN.value,
    )
    db.add(membership)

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


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    normalized_email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    now = utcnow()

    if user is None:
        verify_dummy_password(payload.password)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    locked_until = _ensure_utc(user.locked_until)
    if locked_until is not None and locked_until > now:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked due to repeated failed login attempts.",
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
            ip_address=_client_ip(request),
            details={"failed_attempts": user.failed_login_attempts},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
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
        ip_address=_client_ip(request),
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
    stored = db.scalar(
        select(RefreshSession).where(RefreshSession.token_hash == token_digest)
    )
    if stored is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    if stored.revoked_at is not None:
        # Possible refresh-token replay: revoke the entire session family.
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
            detail="Refresh token has been revoked.",
        )

    if _ensure_utc(stored.expires_at) <= now:
        stored.revoked_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired.",
        )

    user = db.get(User, stored.user_id)
    if user is None or not user.is_active:
        stored.revoked_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive.",
        )

    new_tokens, new_session = _issue_tokens(db, user, settings, family_id=stored.family_id)
    stored.revoked_at = now
    stored.replaced_by_id = new_session.id
    db.commit()
    return new_tokens


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def logout(
    payload: LogoutRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    token_digest = hash_token(payload.refresh_token)
    stored = db.scalar(
        select(RefreshSession).where(
            RefreshSession.token_hash == token_digest,
            RefreshSession.user_id == current_user.id,
        )
    )
    if stored is not None and stored.revoked_at is None:
        stored.revoked_at = utcnow()
        record_audit_event(
            db,
            action="auth.logout",
            actor_id=current_user.id,
            resource_type="refresh_session",
            resource_id=stored.id,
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
