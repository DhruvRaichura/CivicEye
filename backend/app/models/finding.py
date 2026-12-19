import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database.base import Base
from app.models.enums import (
    FindingConfidence,
    FindingReviewStatus,
    FindingSeverity,
)

if TYPE_CHECKING:
    from app.models.scan_job import ScanJob


class Finding(Base):
    """Normalized, reviewable vulnerability candidate from a scanner adapter."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint(
            "scan_job_id",
            "fingerprint",
            name="uq_findings_scan_job_fingerprint",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    scanner_alert_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[FindingSeverity] = mapped_column(
        Enum(FindingSeverity, name="finding_severity", native_enum=False),
        nullable=False,
        index=True,
    )
    confidence: Mapped[FindingConfidence] = mapped_column(
        Enum(FindingConfidence, name="finding_confidence", native_enum=False),
        nullable=False,
    )
    affected_url: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    review_status: Mapped[FindingReviewStatus] = mapped_column(
        Enum(FindingReviewStatus, name="finding_review_status", native_enum=False),
        nullable=False,
        default=FindingReviewStatus.needs_review,
    )
    reviewer_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    cve_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    cwe_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    asset_criticality: Mapped[str] = mapped_column(
        String(20), nullable=False, default="normal"
    )
    internet_exposed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    scan_job: Mapped["ScanJob"] = relationship("ScanJob", back_populates="findings")
