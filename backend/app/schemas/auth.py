"""Authentication and user schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from .validators import reject_control_chars, strip_non_empty


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(default="", max_length=150)
    organization_name: str | None = Field(default=None, max_length=150)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password must not be blank or whitespace-only.")
        if "\x00" in value:
            raise ValueError("Password must not contain null characters.")
        return value

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        if value == "":
            return ""
        return strip_non_empty(value, min_len=1, field_name="full_name")

    @field_validator("organization_name")
    @classmethod
    def validate_org_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return strip_non_empty(value, min_len=2, field_name="organization_name")


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_login_password(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password must not be blank.")
        return value


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=20, max_length=512)

    @field_validator("token")
    @classmethod
    def validate_token(cls, value: str) -> str:
        return strip_non_empty(value, min_len=20, field_name="token")


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=512)

    @field_validator("refresh_token")
    @classmethod
    def validate_refresh(cls, value: str) -> str:
        reject_control_chars(value, "refresh_token")
        return value.strip()


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(default=None, min_length=20, max_length=512)
    all_sessions: bool = False


class MessageResponse(BaseModel):
    message: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class MembershipSummary(BaseModel):
    organization_id: str
    organization_name: str
    role: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: EmailStr
    full_name: str
    is_active: bool
    email_verified: bool
    created_at: datetime
    last_login_at: datetime | None = None


class UserMeOut(UserOut):
    memberships: list[MembershipSummary] = Field(default_factory=list)
