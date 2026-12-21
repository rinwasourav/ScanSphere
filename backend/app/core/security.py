"""Password hashing (Argon2id), JWT access tokens, and opaque security tokens."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from .config import Settings

_password_hasher = PasswordHasher()
# Pre-computed dummy hash to equalize timing when login email does not exist or is locked.
_DUMMY_PASSWORD_HASH = _password_hasher.hash("dummy-timing-equalization-password")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    """Hashes a plaintext password with Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verifies a plaintext password against an Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def verify_dummy_password(password: str) -> None:
    """Burns equivalent Argon2id CPU time for nonexistent/locked accounts."""
    verify_password(password, _DUMMY_PASSWORD_HASH)


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except Exception:  # noqa: BLE001
        return False


def create_access_token(
    user_id: str, settings: Settings, *, token_version: int = 0
) -> tuple[str, int, str]:
    """Creates a short-lived signed JWT access token.

    Returns ``(encoded_token, expires_in_seconds, jti)``.
    """
    now = utcnow()
    expires_delta = timedelta(minutes=settings.access_token_expire_minutes)
    expire = now + expires_delta
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": user_id,
        "type": "access",
        "jti": jti,
        "ver": token_version,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    encoded = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return encoded, int(expires_delta.total_seconds()), jti


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    """Validates and decodes a JWT access token."""
    payload = jwt.decode(
        token,
        settings.secret_key,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "exp", "iat", "type", "jti", "ver"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Token is not an access token.")
    return payload


def generate_refresh_token() -> str:
    """Generates a high-entropy opaque refresh token."""
    return secrets.token_urlsafe(48)


def generate_email_verification_token() -> str:
    """Generates a high-entropy, single-use email verification token."""
    return secrets.token_urlsafe(32)


def hash_token(raw_token: str) -> str:
    """Computes a SHA-256 hex digest for storing opaque tokens safely at rest."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_verification_token() -> str:
    """Generates a random domain-ownership verification challenge token."""
    return f"scansphere-verify-{secrets.token_hex(16)}"
