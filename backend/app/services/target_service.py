from datetime import datetime, timezone
import uuid
from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.models.authorization import Authorization
from app.models.enums import (
    AuditAction,
    AuditOutcome,
    AuthorizationStatus,
    TargetStatus,
    UserRole,
)
from app.models.target import Target
from app.models.user import User
from app.schemas.target import TargetCreate, TargetRead
from app.services.audit_service import record_audit_event


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _effective_auth_summary(
    authorizations: list[Authorization],
) -> tuple[AuthorizationStatus | None, datetime | None]:
    """Compute the target's effective authorization status without treating registration as permission."""
    if not authorizations:
        return None, None
    now = datetime.now(timezone.utc)
    for auth in authorizations:
        if auth.status == AuthorizationStatus.active:
            if _ensure_utc(auth.valid_until) <= now:
                return AuthorizationStatus.expired, auth.valid_until
            return AuthorizationStatus.active, auth.valid_until
    latest = authorizations[0]
    return latest.status, None


def to_target_read(target: Target) -> TargetRead:
    """Convert a Target ORM model into TargetRead with computed authorization summary."""
    auth_status, valid_until = _effective_auth_summary(target.authorizations)
    return TargetRead(
        id=target.id,
        owner_user_id=target.owner_user_id,
        canonical_domain=target.canonical_domain,
        display_name=target.display_name,
        status=target.status,
        is_lab_target=target.is_lab_target,
        authorization_status=auth_status,
        active_authorization_valid_until=valid_until,
        created_at=target.created_at,
        updated_at=target.updated_at,
    )


def create_target(db: Session, current_user: User, payload: TargetCreate) -> TargetRead:
    """Register a new target owned by the authenticated user."""
    existing = db.scalar(
        select(Target).where(
            Target.owner_user_id == current_user.id,
            Target.canonical_domain == payload.domain,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Target domain is already registered for your account.",
        )

    target = Target(
        owner_user_id=current_user.id,
        canonical_domain=payload.domain,
        display_name=payload.display_name,
        status=TargetStatus.registered,
        is_lab_target=payload.is_lab_target,
    )
    db.add(target)
    db.flush()

    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.target_created,
        resource_type="target",
        resource_id=str(target.id),
        outcome=AuditOutcome.success,
        details={
            "canonical_domain": target.canonical_domain,
            "is_lab_target": target.is_lab_target,
        },
    )
    db.commit()
    db.refresh(target)
    return to_target_read(target)


def list_targets(
    db: Session,
    current_user: User,
    *,
    search: str | None = None,
    status_filter: TargetStatus | None = None,
    limit: int = 20,
    offset: int = 0,
) -> tuple[list[TargetRead], int]:
    """List targets visible to the current user with pagination."""
    stmt = select(Target).options(selectinload(Target.authorizations))
    count_stmt = select(func.count()).select_from(Target)

    if current_user.role not in (UserRole.reviewer, UserRole.admin):
        stmt = stmt.where(Target.owner_user_id == current_user.id)
        count_stmt = count_stmt.where(Target.owner_user_id == current_user.id)

    if status_filter is not None:
        stmt = stmt.where(Target.status == status_filter)
        count_stmt = count_stmt.where(Target.status == status_filter)

    if search:
        pattern = f"%{search.strip().lower()}%"
        cond = Target.canonical_domain.ilike(pattern) | Target.display_name.ilike(pattern)
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(Target.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return [to_target_read(row) for row in rows], total


def get_target_for_user(
    db: Session, target_id: uuid.UUID, current_user: User
) -> Target:
    """Fetch a target if visible to current_user; otherwise raise non-disclosing 404."""
    target = db.scalar(
        select(Target)
        .options(selectinload(Target.authorizations))
        .where(Target.id == target_id)
    )
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target not found.",
        )

    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)
    if target.owner_user_id != current_user.id and not is_privileged:
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.access_denied,
            resource_type="target",
            resource_id=str(target_id),
            outcome=AuditOutcome.denied,
            details={"reason": "not_target_owner"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target not found.",
        )
    return target


def archive_target(
    db: Session, target_id: uuid.UUID, current_user: User
) -> TargetRead:
    """Archive a target owned by the user (or admin)."""
    target = get_target_for_user(db, target_id, current_user)
    if target.owner_user_id != current_user.id and current_user.role != UserRole.admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the target owner or an admin can archive this target.",
        )
    if target.status != TargetStatus.archived:
        target.status = TargetStatus.archived
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.target_archived,
            resource_type="target",
            resource_id=str(target.id),
            outcome=AuditOutcome.success,
        )
        db.commit()
        db.refresh(target)
    return to_target_read(target)
