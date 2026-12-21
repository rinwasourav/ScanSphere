"""Audit logging helper that strips sensitive keys before persisting events."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..models.audit import AuditLog

_REDACTED_KEYS = frozenset(
    {"password", "password_hash", "token", "refresh_token", "access_token", "secret", "cookie"}
)


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for key, value in details.items():
        if any(bad in key.lower() for bad in _REDACTED_KEYS):
            clean[key] = "<REDACTED>"
        elif isinstance(value, dict):
            clean[key] = _sanitize_details(value)
        else:
            clean[key] = value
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
