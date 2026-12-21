"""Audit logging helper that recursively redacts sensitive keys and secret-like values."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from ..models.audit import AuditLog

REDACTED = "<REDACTED>"

_REDACTED_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "jwt",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "session",
    "credential",
    "private_key",
    "otp",
    "totp",
    "mfa",
    "recovery_code",
    "csrf",
    "xsrf",
)

_BEARER_PATTERN = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_VERIFICATION_TOKEN_PATTERN = re.compile(r"scansphere-verify-[a-f0-9]+", re.IGNORECASE)


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower().replace("-", "_")
    return any(fragment in lower for fragment in _REDACTED_KEY_FRAGMENTS)


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return _sanitize_details(value)
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, str):
        cleaned = _BEARER_PATTERN.sub(f"Bearer {REDACTED}", value)
        cleaned = _JWT_PATTERN.sub(REDACTED, cleaned)
        cleaned = _VERIFICATION_TOKEN_PATTERN.sub(REDACTED, cleaned)
        return cleaned
    return value


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for key, value in details.items():
        key_str = str(key)
        if _is_sensitive_key(key_str):
            clean[key_str] = REDACTED
        else:
            clean[key_str] = _sanitize_value(value)
    return clean


def record_audit_event(
    db: Session,
    *,
    action: str,
    organization_id: str | None = None,
    actor_id: str | None = None,
    resource_type: str = "",
    resource_id: str = "",
    ip_address: str = "",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        details=_sanitize_details(details),
    )
    db.add(entry)
    return entry
