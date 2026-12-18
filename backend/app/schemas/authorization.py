from datetime import datetime
import re
import uuid
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from app.models.enums import AuthorizationStatus, TestType
from app.schemas.target import validate_canonical_hostname

TIME_HH_MM_REGEX = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")


class AuthorizationScopeCreate(BaseModel):
    """Explicit machine-checkable scope entry for an authorization."""

    host_pattern: str = Field(min_length=3, max_length=253)
    path_prefix: str = Field(default="/", min_length=1, max_length=512)
    test_type: TestType
    max_requests_per_minute: int = Field(default=60, ge=1, le=6000)
    time_window_start: str | None = Field(default=None, max_length=5)
    time_window_end: str | None = Field(default=None, max_length=5)

    @field_validator("host_pattern")
    @classmethod
    def normalize_host(cls, value: str) -> str:
        return validate_canonical_hostname(value)

    @field_validator("path_prefix")
    @classmethod
    def validate_path_prefix(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            raise ValueError("path_prefix must start with '/'.")
        if ".." in cleaned.split("/"):
            raise ValueError("path_prefix must not contain '..' segments.")
        return cleaned

    @field_validator("time_window_start", "time_window_end")
    @classmethod
    def validate_time_window(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if not TIME_HH_MM_REGEX.fullmatch(value):
            raise ValueError("Time window must be in HH:MM 24-hour UTC format.")
        return value

    @model_validator(mode="after")
    def check_time_window_pair(self) -> "AuthorizationScopeCreate":
        if bool(self.time_window_start) != bool(self.time_window_end):
            raise ValueError(
                "Both time_window_start and time_window_end must be provided together."
            )
        return self


class AuthorizationScopeRead(BaseModel):
    """Serialized scope entry."""

    id: uuid.UUID
    host_pattern: str
    path_prefix: str
    test_type: TestType
    max_requests_per_minute: int
    time_window_start: str | None
    time_window_end: str | None

    model_config = ConfigDict(from_attributes=True)


class AuthorizationCreate(BaseModel):
    """Payload for submitting an authorization record."""

    granted_by: str = Field(min_length=2, max_length=255)
    grantor_role: str = Field(min_length=2, max_length=120)
    restrictions: str | None = Field(default=None, max_length=2000)
    valid_from: datetime
    valid_until: datetime
    scopes: list[AuthorizationScopeCreate] = Field(min_length=1)
    idempotency_key: str | None = Field(default=None, max_length=128)

    @model_validator(mode="after")
    def validate_validity_window(self) -> "AuthorizationCreate":
        if self.valid_from.tzinfo is None or self.valid_until.tzinfo is None:
            raise ValueError("valid_from and valid_until must include timezone (UTC).")
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be strictly after valid_from.")
        return self


class AuthorizationReview(BaseModel):
    """Payload for approving or rejecting a pending authorization."""

    review_notes: str | None = Field(default=None, max_length=1000)


class AuthorizationRevoke(BaseModel):
    """Payload for revoking an authorization."""

    reason: str = Field(min_length=3, max_length=1000)


class AuthorizationRead(BaseModel):
    """Authorization record returned by the API."""

    id: uuid.UUID
    target_id: uuid.UUID
    created_by_user_id: uuid.UUID
    granted_by: str
    grantor_role: str
    restrictions: str | None
    status: AuthorizationStatus
    valid_from: datetime
    valid_until: datetime
    evidence_ref: str
    evidence_filename: str
    evidence_checksum: str
    evidence_uploaded_at: datetime
    evidence_uploaded_by: uuid.UUID
    reviewed_by_user_id: uuid.UUID | None
    reviewed_at: datetime | None
    review_notes: str | None
    revoked_by_user_id: uuid.UUID | None
    revoked_at: datetime | None
    revocation_reason: str | None
    created_at: datetime
    updated_at: datetime
    scopes: list[AuthorizationScopeRead]

    model_config = ConfigDict(from_attributes=True)


class AuthorizationListResponse(BaseModel):
    """Paginated list of authorizations."""

    items: list[AuthorizationRead]
    total: int
    limit: int
    offset: int


class PolicyCheckRequest(BaseModel):
    """Request payload for testing the authorization policy evaluator."""

    requested_url: str = Field(min_length=1, max_length=2048)
    requested_test_type: TestType


class PolicyDecisionRead(BaseModel):
    """Structured allow/deny decision from the policy evaluator."""

    allowed: bool
    reason: str
