from datetime import datetime, timezone
import uuid
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.intelligence import CveRecord, FindingIdentity, FindingOccurrence
from app.services.dedup_service import compute_candidate_fingerprint
from app.services.nvd_service import NvdEnrichment


def upsert_cve(
    db: Session,
    item: NvdEnrichment,
    *,
    known_exploited: bool | None = None,
) -> CveRecord:
    """Insert or update a cached NVD CVE record."""
    row = db.get(CveRecord, item.cve_id)
    now = datetime.now(timezone.utc)
    if row is None:
        row = CveRecord(
            cve_id=item.cve_id,
            description=item.description,
            cvss_score=item.cvss_score,
            cvss_severity=item.cvss_severity,
            published=item.published,
            last_modified=item.last_modified,
            references=item.references,
            weaknesses=item.weaknesses,
            known_exploited=bool(known_exploited) if known_exploited is not None else False,
            fetched_at=now,
        )
        db.add(row)
    else:
        row.description = item.description
        row.cvss_score = item.cvss_score
        row.cvss_severity = item.cvss_severity
        row.published = item.published
        row.last_modified = item.last_modified
        row.references = item.references
        row.weaknesses = item.weaknesses
        if known_exploited is not None:
            row.known_exploited = known_exploited
        row.fetched_at = now
    return row


def register_occurrence(
    db: Session,
    *,
    owner_user_id: uuid.UUID,
    finding: Finding,
    target_domain: str = "",
) -> str:
    """Register owner-scoped FindingIdentity and FindingOccurrence without deleting evidence."""
    fp = compute_candidate_fingerprint(finding, target_domain=target_domain)

    identity = db.scalar(
        select(FindingIdentity).where(
            FindingIdentity.owner_user_id == owner_user_id,
            FindingIdentity.fingerprint == fp,
        )
    )
    if identity is None:
        db.add(
            FindingIdentity(
                owner_user_id=owner_user_id,
                fingerprint=fp,
                canonical_finding_id=finding.id,
                algorithm_version="v1",
            )
        )

    existing_occ = db.scalar(
        select(FindingOccurrence).where(
            FindingOccurrence.owner_user_id == owner_user_id,
            FindingOccurrence.finding_id == finding.id,
            FindingOccurrence.scan_job_id == finding.scan_job_id,
            FindingOccurrence.scanner_alert_id == finding.scanner_alert_id,
        )
    )
    if existing_occ is None:
        db.add(
            FindingOccurrence(
                owner_user_id=owner_user_id,
                finding_id=finding.id,
                scan_job_id=finding.scan_job_id,
                scanner_alert_id=finding.scanner_alert_id or "",
                evidence_ref=finding.evidence_ref or "",
            )
        )
    return fp
