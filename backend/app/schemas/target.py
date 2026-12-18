from datetime import datetime
import re
import uuid
from pydantic import BaseModel, ConfigDict, Field, field_validator
from app.models.enums import AuthorizationStatus, TargetStatus

HOSTNAME_REGEX = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
)


def validate_canonical_hostname(value: str) -> str:
    """Normalize and validate an exact hostname (not a URL, IP, or wildcard)."""
    cleaned = value.strip().lower().rstrip(".")
    if (
        "://" in cleaned
        or "/" in cleaned
        or "@" in cleaned
        or ":" in cleaned
        or "*" in cleaned
    ):
        raise ValueError("Enter an exact hostname, not a URL, port, or wildcard.")
    try:
        ascii_host = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized hostname.") from exc
    if not HOSTNAME_REGEX.fullmatch(ascii_host):
        raise ValueError("Invalid hostname format.")
    return ascii_host


class TargetCreate(BaseModel):
    """Payload for registering a new target asset."""

    domain: str = Field(min_length=3, max_length=253)
    display_name: str | None = Field(default=None, max_length=120)
    is_lab_target: bool = Field(default=False)

    @field_validator("domain")
    @classmethod
    def normalize_domain(cls, value: str) -> str:
        return validate_canonical_hostname(value)


class TargetRead(BaseModel):
    """Target representation returned by the API."""

    id: uuid.UUID
    owner_user_id: uuid.UUID
    canonical_domain: str
    display_name: str | None
    status: TargetStatus
    is_lab_target: bool
    authorization_status: AuthorizationStatus | None = None
    active_authorization_valid_until: datetime | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class TargetListResponse(BaseModel):
    """Paginated list of targets."""

    items: list[TargetRead]
    total: int
    limit: int
    offset: int
