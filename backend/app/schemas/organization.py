"""Organization, membership, and audit-log schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from ..core.permissions import Role
from .validators import strip_non_empty


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return strip_non_empty(value, min_len=2, field_name="name")


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    slug: str
    subscription_plan: str
    created_at: datetime


class MembershipAddRequest(BaseModel):
    email: EmailStr
    role: Role = Role.SECURITY_ANALYST


class MembershipUpdateRequest(BaseModel):
    role: Role


class MembershipOut(BaseModel):
    id: str
    user_id: str
    email: EmailStr
    full_name: str
    organization_id: str
    role: str
    created_at: datetime


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str | None
    actor_id: str | None
    action: str
    resource_type: str
    resource_id: str
    ip_address: str
    details: dict
    created_at: datetime
