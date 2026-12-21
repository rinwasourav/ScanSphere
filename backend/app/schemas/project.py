"""Project, target, and authorization schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .validators import reject_control_chars, strip_non_empty


class ProjectCreate(BaseModel):
    organization_id: str
    name: str = Field(min_length=2, max_length=150)
    description: str = Field(default="", max_length=2000)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return strip_non_empty(value, min_len=2, field_name="name")


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=2000)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return strip_non_empty(value, min_len=2, field_name="name")


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    name: str
    description: str
    created_by_id: str | None
    created_at: datetime
    updated_at: datetime


class TargetCreate(BaseModel):
    project_id: str
    name: str = Field(min_length=2, max_length=150)
    base_url: str = Field(min_length=8, max_length=512)
    allow_subdomains: bool = False
    path_prefix: str = Field(default="/", max_length=255)
    verification_method: Literal["dns_txt", "http_file"] = "dns_txt"

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return strip_non_empty(value, min_len=2, field_name="name")

    @field_validator("base_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return strip_non_empty(value, min_len=8, field_name="base_url")

    @field_validator("path_prefix")
    @classmethod
    def validate_prefix(cls, value: str) -> str:
        reject_control_chars(value, "path_prefix")
        return value.strip() or "/"


class VerificationChallengeOut(BaseModel):
    method: str
    token: str
    dns_record_name: str
    dns_record_value: str
    http_file_path: str
    http_file_content: str


class TargetVerificationOut(BaseModel):
    verified: bool
    method: str
    verification_status: str
    verified_at: datetime | None
    detail: str


class ScanReadinessOut(BaseModel):
    target_id: str
    eligible: bool
    ownership_verified: bool
    has_active_authorization: bool
    reasons: list[str] = Field(default_factory=list)


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    project_id: str
    name: str
    base_url: str
    hostname: str
    allow_subdomains: bool
    path_prefix: str
    verification_method: str
    verification_status: str
    verified_at: datetime | None
    status: str
    created_at: datetime
    updated_at: datetime
    challenge: VerificationChallengeOut | None = None


class AuthorizationCreate(BaseModel):
    approver_name: str = Field(min_length=2, max_length=150)
    scope_notes: str = Field(default="", max_length=4000)
    rules_of_engagement: str = Field(default="", max_length=4000)
    reference_document: str = Field(default="", max_length=512)
    attested_permission: bool
    expires_at: datetime

    @field_validator("approver_name")
    @classmethod
    def validate_approver(cls, value: str) -> str:
        return strip_non_empty(value, min_len=2, field_name="approver_name")


class AuthorizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    target_id: str
    approved_by_id: str | None
    approver_name: str
    scope_notes: str
    rules_of_engagement: str
    reference_document: str
    attested_permission: bool
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime
