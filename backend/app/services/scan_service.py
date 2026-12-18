import uuid
from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.config import settings
from app.models.authorization import Authorization
from app.models.enums import (
    AuditAction,
    AuditOutcome,
    FindingConfidence,
    FindingReviewStatus,
    FindingSeverity,
    ScanJobStatus,
    UserRole,
)
from app.models.finding import Finding
from app.models.scan_job import EvidenceObject, ScanEvent, ScanJob
from app.models.user import User
from app.schemas.scan import ScanJobCreate
from app.services.audit_service import record_audit_event
from app.services.authorization_policy import authorize_scan
from app.services.evidence_store import read_scan_report_bytes
from app.services.target_service import get_target_for_user


def create_scan_job(
    db: Session,
    *,
    current_user: User,
    payload: ScanJobCreate,
) -> ScanJob:
    """Create a bounded scan job after strict server-side policy verification."""
    if payload.idempotency_key:
        existing = db.scalar(
            select(ScanJob).where(ScanJob.idempotency_key == payload.idempotency_key)
        )
        if existing is not None:
            if existing.requested_by_user_id != current_user.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Idempotency key already used for a different user.",
                )
            return existing

    target = get_target_for_user(db, payload.target_id, current_user)

    active_count = db.scalar(
        select(func.count())
        .select_from(ScanJob)
        .where(
            ScanJob.requested_by_user_id == current_user.id,
            ScanJob.status.in_(
                [ScanJobStatus.queued, ScanJobStatus.authorizing, ScanJobStatus.running]
            ),
        )
    ) or 0
    if active_count >= settings.SCAN_MAX_CONCURRENT_JOBS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Concurrent scan job limit reached.",
        )

    authorization = (
        db.scalar(
            select(Authorization)
            .options(selectinload(Authorization.scopes))
            .where(Authorization.id == payload.authorization_id)
        )
        if payload.authorization_id is not None
        else None
    )

    scheme = "http" if target.is_lab_target else "https"
    effective_url = payload.target_url or f"{scheme}://{target.canonical_domain}/"

    decision = authorize_scan(
        target,
        authorization,
        payload.scan_profile,
        target_url=effective_url,
    )

    if not decision.allowed:
        rejected_job = ScanJob(
            target_id=target.id,
            authorization_id=authorization.id if authorization else None,
            requested_by_user_id=current_user.id,
            scan_profile=payload.scan_profile,
            target_url=effective_url,
            status=ScanJobStatus.rejected,
            policy_reason_code=decision.reason_code,
            timeout_seconds=payload.timeout_seconds,
            error_code=decision.reason_code,
            idempotency_key=payload.idempotency_key,
        )
        db.add(rejected_job)
        db.flush()
        db.add(
            ScanEvent(
                scan_job_id=rejected_job.id,
                event_type="scan_rejected",
                actor_user_id=current_user.id,
                details_json={"reason_code": decision.reason_code},
            )
        )
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.scan_rejected,
            resource_type="scan_job",
            resource_id=str(rejected_job.id),
            outcome=AuditOutcome.denied,
            details={"reason_code": decision.reason_code},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "message": "Scan request denied by authorization policy.",
                "reason_code": decision.reason_code,
                "scan_job_id": str(rejected_job.id),
            },
        )

    job = ScanJob(
        target_id=target.id,
        authorization_id=authorization.id,
        requested_by_user_id=current_user.id,
        scan_profile=payload.scan_profile,
        target_url=effective_url,
        status=ScanJobStatus.queued,
        policy_reason_code=decision.reason_code,
        timeout_seconds=payload.timeout_seconds,
        idempotency_key=payload.idempotency_key,
    )
    db.add(job)
    db.flush()
    db.add(
        ScanEvent(
            scan_job_id=job.id,
            event_type="scan_queued",
            actor_user_id=current_user.id,
            details_json={"profile": payload.scan_profile.value},
        )
    )
    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.scan_queued,
        resource_type="scan_job",
        resource_id=str(job.id),
        outcome=AuditOutcome.success,
        details={"target_id": str(target.id), "authorization_id": str(authorization.id)},
    )
    db.commit()
    db.refresh(job)
    return job


def list_scan_jobs(
    db: Session,
    *,
    current_user: User,
    status_filter: ScanJobStatus | None = None,
    limit: int = 20,
    offset: int = 0,
) -> tuple[list[ScanJob], int]:
    """List scan jobs visible to current_user."""
    stmt = select(ScanJob)
    count_stmt = select(func.count()).select_from(ScanJob)

    if current_user.role not in (UserRole.reviewer, UserRole.admin):
        stmt = stmt.where(ScanJob.requested_by_user_id == current_user.id)
        count_stmt = count_stmt.where(ScanJob.requested_by_user_id == current_user.id)

    if status_filter is not None:
        stmt = stmt.where(ScanJob.status == status_filter)
        count_stmt = count_stmt.where(ScanJob.status == status_filter)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(ScanJob.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total


def get_scan_job_for_user(
    db: Session, scan_job_id: uuid.UUID, current_user: User
) -> ScanJob:
    """Fetch a scan job if visible to current_user; else raise non-disclosing 404."""
    job = db.scalar(
        select(ScanJob)
        .options(selectinload(ScanJob.events))
        .where(ScanJob.id == scan_job_id)
    )
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found."
        )
    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)
    if job.requested_by_user_id != current_user.id and not is_privileged:
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.access_denied,
            resource_type="scan_job",
            resource_id=str(scan_job_id),
            outcome=AuditOutcome.denied,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found."
        )
    return job


def cancel_scan_job(
    db: Session, scan_job_id: uuid.UUID, current_user: User
) -> ScanJob:
    """Request cancellation for a scan job."""
    job = get_scan_job_for_user(db, scan_job_id, current_user)
    if job.status in (
        ScanJobStatus.completed,
        ScanJobStatus.rejected,
        ScanJobStatus.cancelled,
        ScanJobStatus.failed,
    ):
        return job

    job.cancellation_requested = True
    if job.status in (ScanJobStatus.pending, ScanJobStatus.queued):
        job.status = ScanJobStatus.cancelled

    db.add(
        ScanEvent(
            scan_job_id=job.id,
            event_type="scan_cancellation_requested",
            actor_user_id=current_user.id,
        )
    )
    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.scan_cancelled,
        resource_type="scan_job",
        resource_id=str(job.id),
        outcome=AuditOutcome.success,
    )
    db.commit()
    db.refresh(job)
    return job


def list_findings_for_scan(
    db: Session,
    *,
    scan_job_id: uuid.UUID,
    current_user: User,
    severity: FindingSeverity | None = None,
    confidence: FindingConfidence | None = None,
    review_status: FindingReviewStatus | None = None,
    affected_url: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Finding], int]:
    """List normalized findings for an authorized scan job."""
    get_scan_job_for_user(db, scan_job_id, current_user)

    stmt = select(Finding).where(Finding.scan_job_id == scan_job_id)
    count_stmt = (
        select(func.count())
        .select_from(Finding)
        .where(Finding.scan_job_id == scan_job_id)
    )
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
        count_stmt = count_stmt.where(Finding.severity == severity)
    if confidence is not None:
        stmt = stmt.where(Finding.confidence == confidence)
        count_stmt = count_stmt.where(Finding.confidence == confidence)
    if review_status is not None:
        stmt = stmt.where(Finding.review_status == review_status)
        count_stmt = count_stmt.where(Finding.review_status == review_status)
    if affected_url:
        pattern = f"%{affected_url.strip()}%"
        stmt = stmt.where(Finding.affected_url.ilike(pattern))
        count_stmt = count_stmt.where(Finding.affected_url.ilike(pattern))

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(Finding.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total


def get_scan_report_for_user(
    db: Session, *, scan_job_id: uuid.UUID, current_user: User
) -> tuple[bytes, str]:
    """Return raw report bytes only for an authorized owner or reviewer."""
    job = db.get(ScanJob, scan_job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found."
        )
    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)
    if job.requested_by_user_id != current_user.id and not is_privileged:
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.access_denied,
            resource_type="evidence_object",
            resource_id=str(scan_job_id),
            outcome=AuditOutcome.denied,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access raw scan report.",
        )

    evidence_obj = db.scalar(
        select(EvidenceObject)
        .where(EvidenceObject.scan_job_id == scan_job_id)
        .order_by(EvidenceObject.created_at.desc())
    )
    if evidence_obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Report not available."
        )

    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.evidence_accessed,
        resource_type="evidence_object",
        resource_id=str(evidence_obj.id),
        outcome=AuditOutcome.success,
    )
    db.commit()
    return read_scan_report_bytes(evidence_obj), evidence_obj.content_type
