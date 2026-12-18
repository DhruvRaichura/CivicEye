import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from sqlalchemy import (
    CheckConstraint,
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
from app.models.enums import AuthorizationStatus, TestType

if TYPE_CHECKING:
    from app.models.target import Target


class Authorization(Base):
    """Time-bounded authorization record with evidence metadata and review lifecycle."""

    __tablename__ = "authorizations"
    __table_args__ = (
        CheckConstraint(
            "valid_until > valid_from",
            name="ck_authorizations_valid_window",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("targets.id"), nullable=False, index=True
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True
    )
    granted_by: Mapped[str] = mapped_column(String(255), nullable=False)
    grantor_role: Mapped[str] = mapped_column(String(120), nullable=False)
    restrictions: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[AuthorizationStatus] = mapped_column(
        Enum(AuthorizationStatus, name="authorization_status", native_enum=False),
        nullable=False,
        default=AuthorizationStatus.pending,
        index=True,
    )
    valid_from: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    valid_until: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    # Controlled evidence metadata (never arbitrary client paths)
    evidence_ref: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    evidence_uploaded_by: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False
    )

    # Review & revocation audit fields
    reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128), nullable=True, unique=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    target: Mapped["Target"] = relationship("Target", back_populates="authorizations")
    scopes: Mapped[list["AuthorizationScope"]] = relationship(
        "AuthorizationScope",
        back_populates="authorization",
        cascade="all, delete-orphan",
    )


class AuthorizationScope(Base):
    """Explicit machine-checkable scope boundary for an authorization."""

    __tablename__ = "authorization_scopes"
    __table_args__ = (
        CheckConstraint(
            "max_requests_per_minute > 0",
            name="ck_authorization_scopes_positive_rate_limit",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    authorization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("authorizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    host_pattern: Mapped[str] = mapped_column(String(253), nullable=False)
    path_prefix: Mapped[str] = mapped_column(String(512), nullable=False, default="/")
    test_type: Mapped[TestType] = mapped_column(
        Enum(TestType, name="test_type", native_enum=False),
        nullable=False,
    )
    max_requests_per_minute: Mapped[int] = mapped_column(
        Integer, nullable=False, default=60
    )
    time_window_start: Mapped[str | None] = mapped_column(String(5), nullable=True)
    time_window_end: Mapped[str | None] = mapped_column(String(5), nullable=True)

    authorization: Mapped["Authorization"] = relationship(
        "Authorization", back_populates="scopes"
    )
