import uuid
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.connection import get_db
from app.models.enums import AuditAction, AuditOutcome, UserRole
from app.models.finding import Finding
from app.models.intelligence import CveRecord, FindingOccurrence, TriageRun
from app.models.scan_job import ScanJob
from app.models.target import Target
from app.models.user import User
from app.schemas.intelligence import (
    CveEnrichmentRead,
    EnrichmentResponse,
    IntelligenceRead,
    OccurrenceRead,
    TriageResponse,
)
from app.services.audit_service import record_audit_event
from app.services.intelligence_persistence import register_occurrence, upsert_cve
from app.services.nvd_service import (
    NvdClient,
    NvdEnrichment,
    NvdError,
    is_cache_fresh,
)
from app.services.triage_service import run_advisory_triage

router = APIRouter()
nvd_client = NvdClient()


def _get_authorized_finding(
    db: Session, finding_id: uuid.UUID, current_user: User
) -> tuple[Finding, ScanJob, Target]:
    """Fetch a finding and verify owner or reviewer/admin access; else 404."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
        )
    scan_job = db.get(ScanJob, finding.scan_job_id)
    target = db.get(Target, scan_job.target_id) if scan_job else None
    if scan_job is None or target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
        )

    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)
    is_owner = (
        scan_job.requested_by_user_id == current_user.id
        or target.owner_user_id == current_user.id
    )
    if not is_owner and not is_privileged:
        record_audit_event(
            db,
            actor_user_id=current_user.id,
            action=AuditAction.access_denied,
            resource_type="finding",
            resource_id=str(finding_id),
            outcome=AuditOutcome.denied,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
        )
    return finding, scan_job, target


def _cve_row_to_read(row: CveRecord, *, stale: bool | None = None) -> CveEnrichmentRead:
    is_stale = (
        stale
        if stale is not None
        else not is_cache_fresh(row.fetched_at)
    )
    return CveEnrichmentRead(
        cve_id=row.cve_id,
        description=row.description,
        cvss_score=row.cvss_score,
        cvss_severity=row.cvss_severity,
        published=row.published,
        last_modified=row.last_modified,
        references=row.references or [],
        weaknesses=row.weaknesses or [],
        known_exploited=row.known_exploited,
        stale=is_stale,
        fetched_at=row.fetched_at,
    )


@router.post("/enrich/{finding_id}", response_model=EnrichmentResponse)
async def enrich_finding(
    finding_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Enrich CVEs linked to a finding using cached or live NIST NVD 2.0 lookups."""
    finding, _scan, _target = _get_authorized_finding(db, finding_id, current_user)
    enrichments: list[CveEnrichmentRead] = []

    for cve_id in finding.cve_ids or []:
        cached = db.get(CveRecord, cve_id.strip().upper())
        if cached is not None and is_cache_fresh(cached.fetched_at):
            enrichments.append(_cve_row_to_read(cached, stale=False))
            continue

        try:
            item = await nvd_client.lookup(cve_id)
        except NvdError as exc:
            if cached is not None:
                enrichments.append(_cve_row_to_read(cached, stale=True))
                continue
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)
            ) from exc

        if item is not None:
            row = upsert_cve(db, item)
            db.flush()
            enrichments.append(_cve_row_to_read(row, stale=False))

    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.intelligence_enriched,
        resource_type="finding",
        resource_id=str(finding.id),
        outcome=AuditOutcome.success,
        details={"cve_count": len(enrichments)},
    )
    db.commit()
    return EnrichmentResponse(finding_id=finding.id, enrichments=enrichments)


@router.post("/triage/{finding_id}", response_model=TriageResponse)
def triage_finding(
    finding_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Compute and persist an explainable, advisory-only triage run for a finding."""
    finding, _scan, target = _get_authorized_finding(db, finding_id, current_user)
    owner_id = target.owner_user_id

    enrichment: NvdEnrichment | None = None
    known_exploited = False
    if finding.cve_ids:
        row = db.get(CveRecord, finding.cve_ids[0].strip().upper())
        if row is not None:
            known_exploited = bool(row.known_exploited)
            enrichment = NvdEnrichment(
                cve_id=row.cve_id,
                description=row.description,
                cvss_score=row.cvss_score,
                cvss_severity=row.cvss_severity,
                published=row.published,
                last_modified=row.last_modified,
                references=row.references or [],
                weaknesses=row.weaknesses or [],
            )

    result = run_advisory_triage(
        finding,
        enrichment=enrichment,
        known_exploited=known_exploited,
        target_domain=target.canonical_domain,
    )
    register_occurrence(
        db,
        owner_user_id=owner_id,
        finding=finding,
        target_domain=target.canonical_domain,
    )

    run = TriageRun(
        owner_user_id=owner_id,
        finding_id=finding.id,
        fingerprint=result["fingerprint"],
        risk_score=result["risk_score"],
        priority=result["priority"],
        reasons=result["reasons"],
        summary=result["summary"],
        recommendations=result["recommendations"],
        references=result["references"],
        model_version=result["model_version"],
        prompt_version=result["prompt_version"],
        analyst_review_status=result["analyst_review_status"],
        advisory_only=True,
    )
    db.add(run)
    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.intelligence_triaged,
        resource_type="finding",
        resource_id=str(finding.id),
        outcome=AuditOutcome.success,
        details={"priority": result["priority"], "risk_score": result["risk_score"]},
    )
    db.commit()
    return TriageResponse(finding_id=finding.id, **result)


@router.get("/findings/{finding_id}", response_model=IntelligenceRead)
def read_finding_intelligence(
    finding_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Fetch CVE/CWE enrichment, retained occurrences, and latest advisory triage."""
    finding, _scan, target = _get_authorized_finding(db, finding_id, current_user)
    owner_id = target.owner_user_id

    cve_records: list[CveEnrichmentRead] = []
    for cve_id in finding.cve_ids or []:
        row = db.get(CveRecord, cve_id.strip().upper())
        if row is not None:
            cve_records.append(_cve_row_to_read(row))

    occurrences = db.scalars(
        select(FindingOccurrence)
        .where(
            FindingOccurrence.owner_user_id == owner_id,
            FindingOccurrence.finding_id == finding.id,
        )
        .order_by(FindingOccurrence.observed_at.desc())
    ).all()

    latest = db.scalar(
        select(TriageRun)
        .where(
            TriageRun.owner_user_id == owner_id,
            TriageRun.finding_id == finding.id,
        )
        .order_by(TriageRun.created_at.desc())
    )

    latest_triage = (
        TriageResponse(
            finding_id=finding.id,
            fingerprint=latest.fingerprint,
            priority=latest.priority,
            risk_score=latest.risk_score,
            reasons=latest.reasons or [],
            summary=latest.summary,
            recommendations=latest.recommendations or [],
            references=latest.references or [],
            model_version=latest.model_version,
            prompt_version=latest.prompt_version,
            analyst_review_status=latest.analyst_review_status,
            advisory_only=latest.advisory_only,
        )
        if latest is not None
        else None
    )

    return IntelligenceRead(
        finding_id=finding.id,
        cve_ids=finding.cve_ids or [],
        cwe_ids=finding.cwe_ids or [],
        cve_records=cve_records,
        occurrences=[
            OccurrenceRead(
                scan_job_id=o.scan_job_id,
                scanner_alert_id=o.scanner_alert_id,
                evidence_ref=o.evidence_ref,
                observed_at=o.observed_at,
            )
            for o in occurrences
        ],
        latest_triage=latest_triage,
    )
