from datetime import datetime, timezone
from typing import Literal
import uuid
from pydantic import BaseModel, ConfigDict, Field, field_validator

SocSeverity = Literal["low", "medium", "high", "critical"]
SocAlertStatus = Literal["open", "investigating", "closed"]
IocIndicatorType = Literal["ip", "sha256", "domain"]


class EventIn(BaseModel):
    """Normalized telemetry event ingestion payload."""

    source: str = Field(min_length=1, max_length=80)
    event_type: str = Field(min_length=1, max_length=80)
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    username: str | None = Field(default=None, max_length=120)
    file_hash: str | None = Field(default=None, max_length=128)
    domain: str | None = Field(default=None, max_length=253)
    message: str = Field(default="", max_length=2000)
    severity: SocSeverity = "low"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("timestamp")
    @classmethod
    def ensure_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class SecurityEventRead(BaseModel):
    """Persisted normalized telemetry event."""

    id: uuid.UUID
    owner_user_id: uuid.UUID
    source: str
    event_type: str
    src_ip: str | None
    dst_ip: str | None
    username: str | None
    file_hash: str | None
    domain: str | None
    message: str
    severity: str
    timestamp: datetime
    ingested_at: datetime
    ioc_matches: list[str]

    model_config = ConfigDict(from_attributes=True)


class IocIn(BaseModel):
    """Local threat indicator payload."""

    indicator_type: IocIndicatorType
    value: str = Field(min_length=1, max_length=253)
    confidence: int = Field(default=80, ge=0, le=100)
    source: str = Field(default="local", max_length=100)


class LocalIocRead(BaseModel):
    """Persisted local threat indicator."""

    id: uuid.UUID
    indicator_type: str
    value: str
    confidence: int
    source: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SocAlertRead(BaseModel):
    """Correlated or IOC-matched security alert."""

    id: uuid.UUID
    owner_user_id: uuid.UUID
    title: str
    severity: str
    status: str
    source_ip: str | None
    event_count: int
    reason: str
    event_ids: list[str]
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SocAlertStatusUpdate(BaseModel):
    """Analyst workflow update for an alert."""

    status: SocAlertStatus


class SocDashboardRead(BaseModel):
    """SOC dashboard metrics summary."""

    total_events: int
    open_alerts: int
    severity: dict[str, int]
    ioc_count: int
    recent_alerts: list[SocAlertRead]


class SocSummaryReportRead(BaseModel):
    """Time-bounded JSON incident report for analyst review."""

    generated_at: str
    hours: int
    event_count: int
    alert_count: int
    events: list[SecurityEventRead]
    alerts: list[SocAlertRead]
