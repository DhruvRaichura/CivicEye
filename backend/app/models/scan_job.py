import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database.base import Base
from app.models.enums import ScanJobStatus, ScanProfile

if TYPE_CHECKING:
    from app.models.finding import Finding


class ScanJob(Base):
    """A single bounded scan execution bound to a target and authorization."""

    __tablename__ = "scan_jobs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("targets.id"), nullable=False, index=True
    )
    authorization_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("authorizations.id"), nullable=True, index=True
    )
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True
    )
    scan_profile: Mapped[ScanProfile] = mapped_column(
        Enum(ScanProfile, name="scan_profile", native_enum=False),
        nullable=False,
    )
    target_url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[ScanJobStatus] = mapped_column(
        Enum(ScanJobStatus, name="scan_job_status", native_enum=False),
        nullable=False,
        default=ScanJobStatus.pending,
        index=True,
    )
    policy_reason_code: Mapped[str] = mapped_column(
        String(64), nullable=False, default="PENDING"
    )
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    cancellation_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128), nullable=True, unique=True
    )
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    events: Mapped[list["ScanEvent"]] = relationship(
        "ScanEvent",
        back_populates="scan_job",
        order_by="ScanEvent.timestamp.asc()",
        cascade="all, delete-orphan",
    )
    findings: Mapped[list["Finding"]] = relationship(
        "Finding",
        back_populates="scan_job",
        cascade="all, delete-orphan",
    )
    evidence_objects: Mapped[list["EvidenceObject"]] = relationship(
        "EvidenceObject",
        back_populates="scan_job",
        cascade="all, delete-orphan",
    )


class ScanEvent(Base):
    """Append-only lifecycle audit trail for a scan job."""

    __tablename__ = "scan_events"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    details_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    scan_job: Mapped["ScanJob"] = relationship("ScanJob", back_populates="events")


class EvidenceObject(Base):
    """Private pointer and SHA-256 integrity metadata for raw scanner reports."""

    __tablename__ = "evidence_objects"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    storage_key: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    scan_job: Mapped["ScanJob"] = relationship(
        "ScanJob", back_populates="evidence_objects"
    )
