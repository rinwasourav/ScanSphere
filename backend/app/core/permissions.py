"""Server-side authentication, revocation, email-verification, and RBAC dependencies."""

from __future__ import annotations

from collections.abc import Iterable
from enum import Enum

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database.session import get_db
from ..models.organization import Membership
from ..models.user import RevokedAccessToken, User
from .config import Settings, get_settings
from .security import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    ORG_ADMIN = "org_admin"
    SECURITY_ANALYST = "security_analyst"
    VIEWER = "viewer"


ALL_ROLES = frozenset(role.value for role in Role)
READ_ROLES = frozenset(
    {Role.SUPER_ADMIN.value, Role.ORG_ADMIN.value, Role.SECURITY_ANALYST.value, Role.VIEWER.value}
)
WRITE_ROLES = frozenset(
    {Role.SUPER_ADMIN.value, Role.ORG_ADMIN.value, Role.SECURITY_ANALYST.value}
)
ADMIN_ROLES = frozenset({Role.SUPER_ADMIN.value, Role.ORG_ADMIN.value})


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    """Authenticates the caller and rejects revoked or version-stale access tokens."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_access_token(credentials.credentials, settings)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    jti = payload.get("jti")
    if db.get(RevokedAccessToken, jti) is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = payload.get("sub")
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if payload.get("ver") != user.token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token is no longer valid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    request.state.access_token_payload = payload
    return user


def require_verified_user(current_user: User = Depends(get_current_user)) -> User:
    """Blocks unverified accounts from accessing protected platform resources."""
    if not current_user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email verification is required before accessing this resource.",
        )
    return current_user


def get_org_membership(
    db: Session,
    user: User,
    organization_id: str,
    *,
    allowed_roles: Iterable[str] | None = None,
) -> Membership:
    """Verifies tenant membership and optional role permissions on the server.

    Returns 404 for non-members so callers cannot enumerate foreign organization IDs,
    and 403 when a valid member lacks the required role.
    """
    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.organization_id == organization_id,
        )
    )
    if membership is None:
        if user.is_super_admin:
            return Membership(
                user_id=user.id,
                organization_id=organization_id,
                role=Role.SUPER_ADMIN.value,
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found.",
        )

    if allowed_roles is not None:
        allowed_set = set(allowed_roles)
        if membership.role not in allowed_set and not user.is_super_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action.",
            )
    return membership


def user_org_ids(db: Session, user: User) -> list[str]:
    """Returns all organization IDs the user belongs to."""
    return list(
        db.scalars(select(Membership.organization_id).where(Membership.user_id == user.id))
    )
