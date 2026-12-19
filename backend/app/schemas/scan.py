from datetime import datetime
import uuid
from pydantic import BaseModel, ConfigDict, Field
from app.models.enums import (
    FindingConfidence,
    FindingReviewStatus,
    FindingSeverity,
    ScanJobStatus,
    ScanProfile,
)


class ScanJobCreate(BaseModel):
    """Payload to request a bounded scan job."""

    target_id: uuid.UUID
    authorization_id: uuid.UUID | None = None
    scan_profile: ScanProfile = ScanProfile.zap_baseline_passive
    target_url: str | None = Field(default=None, max_length=2048)
    timeout_seconds: int = Field(default=300, ge=10, le=1800)
    idempotency_key: str | None = Field(default=None, max_length=128)


class ScanEventRead(BaseModel):
    """Append-only scan lifecycle event."""

    id: uuid.UUID
    event_type: str
    actor_user_id: uuid.UUID | None
    timestamp: datetime
    details_json: dict | None

    model_config = ConfigDict(from_attributes=True)


class ScanJobRead(BaseModel):
    """Scan job representation returned by the API (no internal worker secrets)."""

    id: uuid.UUID
    target_id: uuid.UUID
    authorization_id: uuid.UUID | None
    requested_by_user_id: uuid.UUID
    scan_profile: ScanProfile
    target_url: str
    status: ScanJobStatus
    policy_reason_code: str
    timeout_seconds: int
    cancellation_requested: bool
    error_code: str | None
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class ScanJobDetailRead(ScanJobRead):
    """Scan job detail including lifecycle events."""

    events: list[ScanEventRead] = []


class ScanJobListResponse(BaseModel):
    """Paginated list of scan jobs."""

    items: list[ScanJobRead]
    total: int
    limit: int
    offset: int


class FindingRead(BaseModel):
    """Normalized, sanitized vulnerability candidate."""

    id: uuid.UUID
    scan_job_id: uuid.UUID
    scanner: str
    scanner_alert_id: str
    title: str
    description: str
    severity: FindingSeverity
    confidence: FindingConfidence
    affected_url: str
    evidence_summary: str
    evidence_ref: str | None
    fingerprint: str
    review_status: FindingReviewStatus
    reviewer_notes: str | None
    cve_ids: list[str] = []
    cwe_ids: list[str] = []
    asset_criticality: str = "normal"
    internet_exposed: bool = False
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class FindingListResponse(BaseModel):
    """Paginated list of normalized findings."""

    items: list[FindingRead]
    total: int
    limit: int
    offset: int
