import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column
from app.database.base import Base


class FindingIdentity(Base):
    """Owner-scoped canonical candidate identity for repeat finding observations."""

    __tablename__ = "finding_identities"
    __table_args__ = (
        UniqueConstraint(
            "owner_user_id",
            "fingerprint",
            name="uq_identity_owner_fingerprint",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    canonical_finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("findings.id"), nullable=False
    )
    algorithm_version: Mapped[str] = mapped_column(
        String(20), nullable=False, default="v1"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class FindingOccurrence(Base):
    """Retained occurrence of a finding across scans without deleting source evidence."""

    __tablename__ = "finding_occurrences"
    __table_args__ = (
        UniqueConstraint(
            "owner_user_id",
            "finding_id",
            "scan_job_id",
            "scanner_alert_id",
            name="uq_occurrence_scan_alert",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("findings.id"), nullable=False, index=True
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_jobs.id"), nullable=False, index=True
    )
    scanner_alert_id: Mapped[str] = mapped_column(
        String(128), nullable=False, default=""
    )
    evidence_ref: Mapped[str] = mapped_column(Text, nullable=False, default="")
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class CveRecord(Base):
    """Cached NIST NVD CVE 2.0 record with fetch timestamp and KEV signal."""

    __tablename__ = "cve_records"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[str] = mapped_column(
        String(20), nullable=False, default="unknown"
    )
    published: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(40), nullable=True)
    references: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    weaknesses: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    known_exploited: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class TriageRun(Base):
    """Persisted explainable risk score and grounded advisory triage summary."""

    __tablename__ = "triage_runs"
    __table_args__ = (
        Index(
            "ix_triage_owner_finding_created",
            "owner_user_id",
            "finding_id",
            "created_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("findings.id"), nullable=False, index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    priority: Mapped[str] = mapped_column(String(20), nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    recommendations: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    references: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    model_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="deterministic-advisory-v1"
    )
    prompt_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="triage-prompt-v1"
    )
    analyst_review_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="needs_review"
    )
    advisory_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
