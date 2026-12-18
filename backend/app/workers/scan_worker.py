from datetime import datetime, timezone
import socket
from typing import Callable
from urllib.parse import urlsplit
import uuid
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.authorization import Authorization
from app.models.enums import AuditAction, AuditOutcome, ScanJobStatus
from app.models.scan_job import ScanEvent, ScanJob
from app.models.target import Target
from app.scanners.base import ScanCancelledError, ScannerAdapter
from app.services.audit_service import record_audit_event
from app.services.authorization_policy import authorize_scan
from app.services.evidence_store import store_scan_report
from app.services.finding_normalizer import normalize_zap_alerts


def default_dns_resolver(hostname: str) -> list[str]:
    """Resolve hostname to IP addresses immediately before scanner execution."""
    infos = socket.getaddrinfo(hostname, None)
    return list({info[4][0] for info in infos})


def _add_scan_event(
    db: Session,
    *,
    scan_job_id: uuid.UUID,
    event_type: str,
    actor_user_id: uuid.UUID | None,
    details: dict | None = None,
) -> None:
    db.add(
        ScanEvent(
            scan_job_id=scan_job_id,
            event_type=event_type,
            actor_user_id=actor_user_id,
            details_json=details,
        )
    )


async def execute_scan_job(
    db: Session,
    scan_job_id: uuid.UUID,
    scanner_adapter: ScannerAdapter,
    *,
    now_provider: Callable[[], datetime] | None = None,
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> ScanJob:
    """
    Execute a queued scan job with mandatory execution-time authorization recheck.

    Never trusts an earlier API-layer decision: re-reads Target and Authorization
    from PostgreSQL, resolves DNS immediately before execution, enforces timeout
    and cancellation, stores raw evidence privately, and normalizes findings.
    """
    job = db.get(ScanJob, scan_job_id)
    if job is None:
        raise ValueError(f"ScanJob {scan_job_id} not found.")

    if job.status not in (ScanJobStatus.queued, ScanJobStatus.pending):
        return job

    if job.cancellation_requested:
        job.status = ScanJobStatus.cancelled
        job.finished_at = datetime.now(timezone.utc)
        _add_scan_event(
            db,
            scan_job_id=job.id,
            event_type="scan_cancelled",
            actor_user_id=job.requested_by_user_id,
            details={"reason": "cancelled_before_start"},
        )
        db.commit()
        db.refresh(job)
        return job

    job.status = ScanJobStatus.authorizing
    db.commit()

    target = db.get(Target, job.target_id)
    authorization = (
        db.scalar(
            select(Authorization)
            .options(selectinload(Authorization.scopes))
            .where(Authorization.id == job.authorization_id)
        )
        if job.authorization_id is not None
        else None
    )

    resolved_ips: list[str] | None = None
    if target is not None and not target.is_lab_target:
        host = urlsplit(job.target_url).hostname or target.canonical_domain
        resolver = dns_resolver or default_dns_resolver
        try:
            resolved_ips = resolver(host)
        except Exception:
            resolved_ips = []

    now = (now_provider or (lambda: datetime.now(timezone.utc)))()
    decision = authorize_scan(
        target,
        authorization,
        job.scan_profile,
        now=now,
        target_url=job.target_url,
        resolved_ips=resolved_ips,
    )
    if not decision.allowed:
        job.status = ScanJobStatus.rejected
        job.policy_reason_code = decision.reason_code
        job.error_code = decision.reason_code
        job.finished_at = datetime.now(timezone.utc)
        _add_scan_event(
            db,
            scan_job_id=job.id,
            event_type="scan_rejected_at_worker",
            actor_user_id=job.requested_by_user_id,
            details={"reason_code": decision.reason_code},
        )
        record_audit_event(
            db,
            actor_user_id=job.requested_by_user_id,
            action=AuditAction.scan_rejected,
            resource_type="scan_job",
            resource_id=str(job.id),
            outcome=AuditOutcome.denied,
            details={"reason_code": decision.reason_code},
        )
        db.commit()
        db.refresh(job)
        return job

    job.status = ScanJobStatus.running
    job.started_at = datetime.now(timezone.utc)
    _add_scan_event(
        db,
        scan_job_id=job.id,
        event_type="scan_started",
        actor_user_id=job.requested_by_user_id,
        details={"profile": job.scan_profile.value},
    )
    record_audit_event(
        db,
        actor_user_id=job.requested_by_user_id,
        action=AuditAction.scan_started,
        resource_type="scan_job",
        resource_id=str(job.id),
        outcome=AuditOutcome.success,
        details={"target_id": str(job.target_id), "profile": job.scan_profile.value},
    )
    db.commit()

    def _is_cancelled() -> bool:
        db.refresh(job)
        return bool(job.cancellation_requested)

    try:
        result = await scanner_adapter.run_scan(
            job.target_url,
            job.scan_profile,
            job.timeout_seconds,
            cancellation_check=_is_cancelled,
        )
    except ScanCancelledError:
        job.status = ScanJobStatus.cancelled
        job.finished_at = datetime.now(timezone.utc)
        _add_scan_event(
            db,
            scan_job_id=job.id,
            event_type="scan_cancelled",
            actor_user_id=job.requested_by_user_id,
        )
        record_audit_event(
            db,
            actor_user_id=job.requested_by_user_id,
            action=AuditAction.scan_cancelled,
            resource_type="scan_job",
            resource_id=str(job.id),
            outcome=AuditOutcome.success,
        )
        db.commit()
        db.refresh(job)
        return job
    except TimeoutError:
        job.status = ScanJobStatus.failed
        job.error_code = "WORKER_TIMEOUT"
        job.error_message = "Scan exceeded maximum execution timeout."
        job.finished_at = datetime.now(timezone.utc)
        _add_scan_event(
            db,
            scan_job_id=job.id,
            event_type="scan_failed",
            actor_user_id=job.requested_by_user_id,
            details={"error_code": "WORKER_TIMEOUT"},
        )
        record_audit_event(
            db,
            actor_user_id=job.requested_by_user_id,
            action=AuditAction.scan_failed,
            resource_type="scan_job",
            resource_id=str(job.id),
            outcome=AuditOutcome.failure,
            details={"error_code": "WORKER_TIMEOUT"},
        )
        db.commit()
        db.refresh(job)
        return job
    except Exception:
        job.status = ScanJobStatus.failed
        job.error_code = "SCANNER_ERROR"
        job.error_message = "Scanner execution failed safely."
        job.finished_at = datetime.now(timezone.utc)
        _add_scan_event(
            db,
            scan_job_id=job.id,
            event_type="scan_failed",
            actor_user_id=job.requested_by_user_id,
            details={"error_code": "SCANNER_ERROR"},
        )
        record_audit_event(
            db,
            actor_user_id=job.requested_by_user_id,
            action=AuditAction.scan_failed,
            resource_type="scan_job",
            resource_id=str(job.id),
            outcome=AuditOutcome.failure,
            details={"error_code": "SCANNER_ERROR"},
        )
        db.commit()
        db.refresh(job)
        return job

    job.status = ScanJobStatus.normalizing
    db.commit()

    report_bytes = result.get("report_bytes", b"{}")
    alerts = result.get("alerts", [])

    evidence_obj = store_scan_report(
        db, scan_job_id=job.id, report_bytes=report_bytes
    )
    findings = normalize_zap_alerts(
        db,
        scan_job_id=job.id,
        alerts=alerts,
        evidence_ref=evidence_obj.storage_key,
    )

    job.status = ScanJobStatus.completed
    job.finished_at = datetime.now(timezone.utc)
    _add_scan_event(
        db,
        scan_job_id=job.id,
        event_type="scan_completed",
        actor_user_id=job.requested_by_user_id,
        details={"finding_count": len(findings), "evidence_sha256": evidence_obj.sha256},
    )
    record_audit_event(
        db,
        actor_user_id=job.requested_by_user_id,
        action=AuditAction.scan_completed,
        resource_type="scan_job",
        resource_id=str(job.id),
        outcome=AuditOutcome.success,
        details={"finding_count": len(findings)},
    )
    db.commit()
    db.refresh(job)
    return job
