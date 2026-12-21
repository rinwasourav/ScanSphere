"""Application settings loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_MARKERS = (
    "change_me",
    "changeme",
    "replace_me",
    "your-secret",
    "example",
    "placeholder",
    "default-secret",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="SCANSPHERE_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "ScanSphere Control Plane"
    api_v1_prefix: str = "/api/v1"
    environment: Literal["development", "staging", "production", "test"] = "development"
    deployment_mode: Literal["cloud", "self_hosted"] = "cloud"
    debug: bool = False

    # PostgreSQL in staging/production; SQLite permitted for local dev/tests.
    database_url: str = "sqlite:///./scansphere_dev.db"
    # Optional least-privilege DB URL dedicated to isolated scanning workers.
    worker_database_url: str | None = None

    # Redis broker/result backend for Celery scan orchestration.
    redis_url: str = "redis://127.0.0.1:6379/0"
    celery_task_soft_time_limit: int = 900
    celery_task_time_limit: int = 960
    scan_default_max_retries: int = 2
    scan_max_allowed_pages: int = 100
    scan_max_allowed_requests: int = 2000
    scan_max_allowed_duration: int = 1800
    scan_max_allowed_threads: int = 10
    scan_min_request_delay: float = 0.1

    # Signing secret for short-lived JWT access tokens.
    # In production, SCANSPHERE_SECRET_KEY MUST be explicitly supplied.
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 14
    email_verification_expire_hours: int = 24
    frontend_base_url: str = "http://localhost:3000"

    # Progressive login lockout & rate-limiting policy.
    max_failed_login_attempts: int = 5
    account_lockout_minutes: int = 15
    login_rate_limit_per_ip: int = 20
    login_rate_limit_per_email: int = 10
    login_rate_limit_window_seconds: int = 60
    verification_rate_limit_per_ip: int = 10
    verification_rate_limit_window_seconds: int = 60

    # Target SSRF policy: cloud mode blocks private/loopback targets by default.
    allow_private_targets: bool = False

    # Allowed browser origins (comma-separated in env or JSON list).
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    @model_validator(mode="after")
    def validate_production_settings(self) -> Settings:
        if self.environment == "production":
            if self.debug:
                raise ValueError("DEBUG must be False in production.")
            if "secret_key" not in self.model_fields_set:
                raise ValueError(
                    "SCANSPHERE_SECRET_KEY must be explicitly configured in production."
                )
            lowered = self.secret_key.strip().lower()
            if len(self.secret_key.strip()) < 32 or any(
                marker in lowered for marker in _PLACEHOLDER_MARKERS
            ):
                raise ValueError(
                    "SCANSPHERE_SECRET_KEY must be a non-placeholder secret of at least 32 characters in production."
                )
            if self.database_url.startswith("sqlite"):
                raise ValueError("Production deployments must use PostgreSQL, not SQLite.")
        if self.deployment_mode == "cloud" and self.allow_private_targets:
            raise ValueError(
                "SCANSPHERE_ALLOW_PRIVATE_TARGETS cannot be enabled when deployment_mode='cloud'."
            )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
