import uuid
from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.connection import get_db
from app.models.enums import (
    FindingConfidence,
    FindingReviewStatus,
    FindingSeverity,
    ScanJobStatus,
)
from app.models.user import User
from app.schemas.scan import (
    FindingListResponse,
    ScanJobCreate,
    ScanJobDetailRead,
    ScanJobListResponse,
    ScanJobRead,
)
from app.services import scan_service

router = APIRouter()


@router.post("", response_model=ScanJobRead, status_code=status.HTTP_201_CREATED)
def create_scan_job(
    payload: ScanJobCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Create a bounded scan job after strict server-side authorization checks."""
    return scan_service.create_scan_job(
        db, current_user=current_user, payload=payload
    )


@router.get("", response_model=ScanJobListResponse)
def list_scan_jobs(
    status_filter: ScanJobStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List scan jobs visible to the authenticated user."""
    items, total = scan_service.list_scan_jobs(
        db,
        current_user=current_user,
        status_filter=status_filter,
        limit=limit,
        offset=offset,
    )
    return ScanJobListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{scan_id}", response_model=ScanJobDetailRead)
def get_scan_job(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get scan job status and lifecycle events."""
    return scan_service.get_scan_job_for_user(db, scan_id, current_user)


@router.post("/{scan_id}/cancel", response_model=ScanJobRead)
def cancel_scan_job(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Request cancellation for a scan job."""
    return scan_service.cancel_scan_job(db, scan_id, current_user)


@router.get("/{scan_id}/findings", response_model=FindingListResponse)
def list_scan_findings(
    scan_id: uuid.UUID,
    severity: FindingSeverity | None = Query(default=None),
    confidence: FindingConfidence | None = Query(default=None),
    review_status: FindingReviewStatus | None = Query(default=None),
    affected_url: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List normalized, sanitized findings for a scan job."""
    items, total = scan_service.list_findings_for_scan(
        db,
        scan_job_id=scan_id,
        current_user=current_user,
        severity=severity,
        confidence=confidence,
        review_status=review_status,
        affected_url=affected_url,
        limit=limit,
        offset=offset,
    )
    return FindingListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{scan_id}/report")
def download_scan_report(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Download raw scanner report (authorized owner/reviewer only)."""
    report_bytes, content_type = scan_service.get_scan_report_for_user(
        db, scan_job_id=scan_id, current_user=current_user
    )
    return Response(
        content=report_bytes,
        media_type=content_type,
        headers={
            "Content-Disposition": f'attachment; filename="scan-{scan_id}.json"'
        },
    )
