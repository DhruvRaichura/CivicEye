import uuid
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.connection import get_db
from app.models.user import User
from app.schemas.soc import (
    EventIn,
    IocIn,
    LocalIocRead,
    SecurityEventRead,
    SocAlertRead,
    SocAlertStatus,
    SocAlertStatusUpdate,
    SocDashboardRead,
    SocSummaryReportRead,
)
from app.services import soc_service

router = APIRouter()


@router.post("/events", response_model=SecurityEventRead, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: EventIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Ingest a normalized security telemetry event."""
    return soc_service.ingest_event(db, current_user=current_user, payload=payload)


@router.get("/events", response_model=list[SecurityEventRead])
def list_events(
    limit: int = Query(default=100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List recent ingested security events."""
    return soc_service.list_events(db, current_user=current_user, limit=limit)


@router.get("/alerts", response_model=list[SocAlertRead])
def list_alerts(
    alert_status: SocAlertStatus | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List correlated and IOC-matched alerts."""
    return soc_service.list_alerts(
        db, current_user=current_user, status_filter=alert_status
    )


@router.patch("/alerts/{alert_id}", response_model=SocAlertRead)
def update_alert_status(
    alert_id: uuid.UUID,
    payload: SocAlertStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update an alert's lifecycle status."""
    return soc_service.update_alert_status(
        db, alert_id=alert_id, current_user=current_user, new_status=payload.status
    )


@router.get("/dashboard", response_model=SocDashboardRead)
def get_dashboard(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return SOC dashboard metrics."""
    return soc_service.get_dashboard(db, current_user=current_user)


@router.get("/reports/summary", response_model=SocSummaryReportRead)
def export_summary_report(
    hours: int = Query(default=24, ge=1, le=720),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Export a time-bounded JSON incident summary report."""
    return soc_service.generate_summary_report(
        db, current_user=current_user, hours=hours
    )


@router.post("/iocs", response_model=LocalIocRead, status_code=status.HTTP_201_CREATED)
def add_local_ioc(
    payload: IocIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Add or update a local threat indicator (IP, domain, SHA-256)."""
    return soc_service.add_local_ioc(db, current_user=current_user, payload=payload)
