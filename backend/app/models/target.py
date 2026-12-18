import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database.base import Base
from app.models.enums import TargetStatus

if TYPE_CHECKING:
    from app.models.authorization import Authorization
    from app.models.user import User


class Target(Base):
    """A registered target asset. Registration never implies authorization."""

    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint(
            "owner_user_id",
            "canonical_domain",
            name="uq_targets_owner_canonical_domain",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    owner_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=False, index=True
    )
    canonical_domain: Mapped[str] = mapped_column(
        String(253), nullable=False, index=True
    )
    display_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[TargetStatus] = mapped_column(
        Enum(TargetStatus, name="target_status", native_enum=False),
        nullable=False,
        default=TargetStatus.registered,
    )
    is_lab_target: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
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

    owner: Mapped["User"] = relationship("User")
    authorizations: Mapped[list["Authorization"]] = relationship(
        "Authorization",
        back_populates="target",
        order_by="Authorization.created_at.desc()",
    )
