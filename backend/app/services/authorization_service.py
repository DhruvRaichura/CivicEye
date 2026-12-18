from datetime import datetime, timezone
import uuid
from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.models.authorization import Authorization, AuthorizationScope
from app.models.enums import (
    AuditAction,
    AuditOutcome,
    AuthorizationStatus,
    TargetStatus,
    TestType,
    UserRole,
)
from app.models.user import User
from app.schemas.authorization import AuthorizationCreate
from app.services.audit_service import record_audit_event
from app.services.evidence_service import store_evidence_file
from app.services.scope_policy import PolicyDecision, evaluate_authorization
from app.services.target_service import get_target_for_user


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def create_authorization(
    db: Session,
    *,
    target_id: uuid.UUID,
    current_user: User,
    payload: AuthorizationCreate,
    evidence_bytes: bytes,
    evidence_filename: str,
) -> Authorization:
    """Create a pending authorization record with controlled evidence upload and scopes."""
    target = get_target_for_user(db, target_id, current_user)
    if target.owner_user_id != current_user.id and current_user.role != UserRole.admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the target owner can submit an authorization.",
        )
    if target.status == TargetStatus.archived:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Cannot create authorization for an archived target.",
        )

    if payload.idempotency_key:
        existing = db.scalar(
            select(Authorization)
            .options(selectinload(Authorization.scopes))
            .where(Authorization.idempotency_key == payload.idempotency_key)
        )
        if existing is not None:
            if existing.target_id != target.id or existing.created_by_user_id != current_user.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Idempotency key already used for a different request.",
                )
            return existing

    evidence_ref, safe_name, checksum = store_evidence_file(
        evidence_bytes, evidence_filename
    )

    auth = Authorization(
        target_id=target.id,
        created_by_user_id=current_user.id,
        granted_by=payload.granted_by,
        grantor_role=payload.grantor_role,
        restrictions=payload.restrictions,
        status=AuthorizationStatus.pending,
        valid_from=_ensure_utc(payload.valid_from),
        valid_until=_ensure_utc(payload.valid_until),
        evidence_ref=evidence_ref,
        evidence_filename=safe_name,
        evidence_checksum=checksum,
        evidence_uploaded_by=current_user.id,
        idempotency_key=payload.idempotency_key,
    )
    for scope_in in payload.scopes:
        auth.scopes.append(
            AuthorizationScope(
                host_pattern=scope_in.host_pattern,
                path_prefix=scope_in.path_prefix,
                test_type=scope_in.test_type,
                max_requests_per_minute=scope_in.max_requests_per_minute,
                time_window_start=scope_in.time_window_start,
                time_window_end=scope_in.time_window_end,
            )
        )

    db.add(auth)
    db.flush()

    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.authorization_submitted,
        resource_type="authorization",
        resource_id=str(auth.id),
        outcome=AuditOutcome.success,
        details={
            "target_id": str(target.id),
            "evidence_checksum": checksum,
            "scope_count": len(auth.scopes),
        },
    )
    db.commit()
    db.refresh(auth)
    return db.scalar(
        select(Authorization)
        .options(selectinload(Authorization.scopes))
        .where(Authorization.id == auth.id)
    )


def list_authorizations_for_target(
    db: Session,
    *,
    target_id: uuid.UUID,
    current_user: User,
    limit: int = 20,
    offset: int = 0,
) -> tuple[list[Authorization], int]:
    """List authorization history for a target visible to current_user."""
    get_target_for_user(db, target_id, current_user)
    count_stmt = (
        select(func.count())
        .select_from(Authorization)
        .where(Authorization.target_id == target_id)
    )
    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        select(Authorization)
        .options(selectinload(Authorization.scopes))
        .where(Authorization.target_id == target_id)
        .order_by(Authorization.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return list(rows), total


def get_authorization_for_user(
    db: Session, authorization_id: uuid.UUID, current_user: User
) -> Authorization:
    """Fetch an authorization record if visible to current_user; else 404."""
    auth = db.scalar(
        select(Authorization)
        .options(
            selectinload(Authorization.scopes),
            selectinload(Authorization.target),
        )
        .where(Authorization.id == authorization_id)
    )
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorization not found.",
        )

    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)
    if auth.target.owner_user_id != current_user.id and not is_privileged:
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.access_denied,
            resource_type="authorization",
            resource_id=str(authorization_id),
            outcome=AuditOutcome.denied,
            details={"reason": "not_target_owner"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorization not found.",
        )
    return auth


def approve_authorization(
    db: Session,
    *,
    authorization_id: uuid.UUID,
    reviewer_user: User,
    review_notes: str | None = None,
) -> Authorization:
    """Approve a pending authorization, marking it active."""
    if reviewer_user.role not in (UserRole.reviewer, UserRole.admin):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reviewer privileges are required to approve authorizations.",
        )
    auth = get_authorization_for_user(db, authorization_id, reviewer_user)
    if auth.status != AuthorizationStatus.pending:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot approve authorization in '{auth.status.value}' status.",
        )
    now = datetime.now(timezone.utc)
    if _ensure_utc(auth.valid_until) <= now:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Cannot approve an authorization whose validity window has already expired.",
        )

    auth.status = AuthorizationStatus.active
    auth.reviewed_by_user_id = reviewer_user.id
    auth.reviewed_at = now
    auth.review_notes = review_notes

    record_audit_event(
        db,
        actor_user_id=reviewer_user.id,
        action=AuditAction.authorization_approved,
        resource_type="authorization",
        resource_id=str(auth.id),
        outcome=AuditOutcome.success,
        details={"target_id": str(auth.target_id)},
    )
    db.commit()
    db.refresh(auth)
    return auth


def reject_authorization(
    db: Session,
    *,
    authorization_id: uuid.UUID,
    reviewer_user: User,
    review_notes: str | None = None,
) -> Authorization:
    """Reject a pending authorization."""
    if reviewer_user.role not in (UserRole.reviewer, UserRole.admin):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reviewer privileges are required to reject authorizations.",
        )
    auth = get_authorization_for_user(db, authorization_id, reviewer_user)
    if auth.status != AuthorizationStatus.pending:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot reject authorization in '{auth.status.value}' status.",
        )

    now = datetime.now(timezone.utc)
    auth.status = AuthorizationStatus.rejected
    auth.reviewed_by_user_id = reviewer_user.id
    auth.reviewed_at = now
    auth.review_notes = review_notes

    record_audit_event(
        db,
        actor_user_id=reviewer_user.id,
        action=AuditAction.authorization_rejected,
        resource_type="authorization",
        resource_id=str(auth.id),
        outcome=AuditOutcome.success,
        details={"target_id": str(auth.target_id)},
    )
    db.commit()
    db.refresh(auth)
    return auth


def revoke_authorization(
    db: Session,
    *,
    authorization_id: uuid.UUID,
    current_user: User,
    reason: str,
) -> Authorization:
    """Revoke an authorization immediately. Idempotent if already revoked."""
    auth = get_authorization_for_user(db, authorization_id, current_user)
    if auth.status == AuthorizationStatus.revoked:
        return auth

    if auth.status in (AuthorizationStatus.rejected, AuthorizationStatus.expired):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot revoke authorization in '{auth.status.value}' status.",
        )

    now = datetime.now(timezone.utc)
    auth.status = AuthorizationStatus.revoked
    auth.revoked_by_user_id = current_user.id
    auth.revoked_at = now
    auth.revocation_reason = reason

    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.authorization_revoked,
        resource_type="authorization",
        resource_id=str(auth.id),
        outcome=AuditOutcome.success,
        details={"target_id": str(auth.target_id), "reason": reason},
    )
    db.commit()
    db.refresh(auth)
    return auth


def evaluate_target_policy(
    db: Session,
    *,
    target_id: uuid.UUID,
    current_user: User,
    requested_url: str,
    requested_test_type: TestType,
) -> PolicyDecision:
    """Evaluate whether a target has active, in-scope authorization for a request."""
    target = get_target_for_user(db, target_id, current_user)
    active_auth = db.scalar(
        select(Authorization)
        .options(selectinload(Authorization.scopes))
        .where(
            Authorization.target_id == target.id,
            Authorization.status == AuthorizationStatus.active,
        )
        .order_by(Authorization.created_at.desc())
    )
    decision = evaluate_authorization(
        active_auth,
        requested_url,
        requested_test_type,
        target_status=target.status,
        allow_http_for_lab=target.is_lab_target,
    )
    if not decision.allowed:
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.access_denied,
            resource_type="target",
            resource_id=str(target.id),
            outcome=AuditOutcome.denied,
            details={"reason": decision.reason, "requested_test_type": requested_test_type.value},
        )
        db.commit()
    return decision
