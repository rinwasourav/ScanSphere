"""Pydantic schemas for scans, background scan jobs, findings, and evidence."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .validators import reject_control_chars

ScanProfileLiteral = Literal["passive", "low_impact", "intensive"]
LifecycleLiteral = Literal["new", "existing", "fixed", "reopened", "accepted_risk"]
VerificationLiteral = Literal[
    "potential",
    "needs_verification",
    "confirmed",
    "false_positive",
    "not_reproducible",
    "accepted_risk",
    "fixed",
    "reopened",
]


class ScanConfigIn(BaseModel):
    max_pages: int = Field(default=15, ge=1, le=500)
    max_requests: int = Field(default=300, ge=1, le=10000)
    max_duration: int = Field(default=600, ge=10, le=7200)
    delay: float = Field(default=0.2, ge=0.0, le=10.0)
    threads: int = Field(default=3, ge=1, le=20)
    render_js: bool = False


class ScanCreate(BaseModel):
    target_id: str
    profile: ScanProfileLiteral = "low_impact"
    config: ScanConfigIn = Field(default_factory=ScanConfigIn)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("idempotency_key")
    @classmethod
    def validate_idempotency_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        reject_control_chars(value, "idempotency_key")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("idempotency_key must not be whitespace-only.")
        return cleaned


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    project_id: str
    target_id: str
    created_by_id: str | None
    profile: str
    status: str
    progress_pct: int
    current_stage: str
    config: dict
    idempotency_key: str | None
    pages_crawled: int
    endpoints_discovered: int
    requests_sent: int
    error_message: str
    cancel_requested_at: datetime | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ScanJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    scan_id: str
    celery_task_id: str | None
    worker_id: str
    status: str
    attempt: int
    max_retries: int
    progress_pct: int
    heartbeat_at: datetime | None
    error_message: str
    execution_metadata: dict
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ScanCancelOut(BaseModel):
    scan_id: str
    status: str
    cancel_requested_at: datetime | None
    message: str


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    finding_id: str
    scan_id: str | None
    evidence_type: str
    indicator: str
    snippet: str
    request_metadata: dict
    verification_method: str
    captured_at: datetime
    created_at: datetime


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    project_id: str
    target_id: str
    first_scan_id: str | None
    last_scan_id: str | None
    fingerprint: str
    vulnerability_type: str
    title: str
    endpoint: str
    http_method: str
    parameter: str
    severity: str
    confidence: str
    verification_status: str
    lifecycle_status: str
    cvss_score: float | None
    cvss_vector: str
    cvss_source: str
    description: str
    remediation: str
    curl_poc: str
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime


class FindingDetailOut(FindingOut):
    evidence_items: list[EvidenceOut] = Field(default_factory=list)


class FindingUpdate(BaseModel):
    lifecycle_status: LifecycleLiteral | None = None
    verification_status: VerificationLiteral | None = None
