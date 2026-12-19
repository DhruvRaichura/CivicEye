from datetime import datetime, timedelta, timezone
import uuid
from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.enums import AuditAction, AuditOutcome, UserRole
from app.models.soc import LocalIoc, SecurityEvent, SocAlert
from app.models.user import User
from app.schemas.soc import EventIn, IocIn
from app.services.audit_service import record_audit_event

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def add_local_ioc(db: Session, *, current_user: User, payload: IocIn) -> LocalIoc:
    """Add or update an exact local IOC for the authenticated user."""
    norm_val = payload.value.strip().lower()
    existing = db.scalar(
        select(LocalIoc).where(
            LocalIoc.owner_user_id == current_user.id,
            LocalIoc.indicator_type == payload.indicator_type,
            LocalIoc.value == norm_val,
        )
    )
    if existing is not None:
        existing.confidence = payload.confidence
        existing.source = payload.source
        db.commit()
        db.refresh(existing)
        return existing

    ioc = LocalIoc(
        owner_user_id=current_user.id,
        indicator_type=payload.indicator_type,
        value=norm_val,
        confidence=payload.confidence,
        source=payload.source,
    )
    db.add(ioc)
    db.flush()
    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.soc_ioc_added,
        resource_type="local_ioc",
        resource_id=str(ioc.id),
        outcome=AuditOutcome.success,
        details={"indicator_type": ioc.indicator_type},
    )
    db.commit()
    db.refresh(ioc)
    return ioc


def _match_iocs(db: Session, owner_user_id: uuid.UUID, event_in: EventIn) -> list[str]:
    candidates = [
        ("ip", event_in.src_ip),
        ("ip", event_in.dst_ip),
        ("sha256", event_in.file_hash),
        ("domain", event_in.domain),
    ]
    matches: list[str] = []
    for kind, raw_val in candidates:
        if not raw_val:
            continue
        norm_val = raw_val.strip().lower()
        found = db.scalar(
            select(LocalIoc).where(
                LocalIoc.owner_user_id == owner_user_id,
                LocalIoc.indicator_type == kind,
                LocalIoc.value == norm_val,
            )
        )
        if found is not None:
            matches.append(f"{kind}:{norm_val}")
    return matches


def _upsert_open_alert(
    db: Session,
    *,
    owner_user_id: uuid.UUID,
    title: str,
    severity: str,
    source_ip: str | None,
    count: int,
    reason: str,
    event_ids: list[str],
) -> SocAlert:
    existing = db.scalar(
        select(SocAlert).where(
            SocAlert.owner_user_id == owner_user_id,
            SocAlert.status != "closed",
            SocAlert.title == title,
            SocAlert.source_ip == source_ip,
        )
    )
    if existing is not None:
        existing.event_count = max(existing.event_count, count)
        existing.event_ids = sorted(set((existing.event_ids or []) + event_ids))
        existing.reason = reason
        if SEVERITY_RANK.get(severity, 1) > SEVERITY_RANK.get(existing.severity, 1):
            existing.severity = severity
        return existing

    alert = SocAlert(
        owner_user_id=owner_user_id,
        title=title,
        severity=severity,
        status="open",
        source_ip=source_ip,
        event_count=count,
        reason=reason,
        event_ids=sorted(set(event_ids)),
    )
    db.add(alert)
    return alert


def ingest_event(
    db: Session,
    *,
    current_user: User,
    payload: EventIn,
    window_seconds: int | None = None,
    threshold: int | None = None,
) -> SecurityEvent:
    """Ingest a normalized event, match local IOCs, and correlate repeated source activity."""
    matches = _match_iocs(db, current_user.id, payload)
    event = SecurityEvent(
        owner_user_id=current_user.id,
        source=payload.source,
        event_type=payload.event_type,
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        username=payload.username,
        file_hash=payload.file_hash,
        domain=payload.domain,
        message=payload.message,
        severity=payload.severity,
        timestamp=_ensure_utc(payload.timestamp),
        ioc_matches=matches,
    )
    db.add(event)
    db.flush()

    event_id_str = str(event.id)
    if matches:
        _upsert_open_alert(
            db,
            owner_user_id=current_user.id,
            title="Threat-intelligence indicator match",
            severity="high",
            source_ip=event.src_ip,
            count=1,
            reason="Event matched local IOC(s): " + ", ".join(matches),
            event_ids=[event_id_str],
        )

    eff_window = max(
        1,
        window_seconds
        if window_seconds is not None
        else settings.SOC_CORRELATION_WINDOW_SECONDS,
    )
    eff_threshold = max(
        2,
        threshold if threshold is not None else settings.SOC_CORRELATION_THRESHOLD,
    )

    if event.src_ip:
        cutoff = _ensure_utc(event.timestamp) - timedelta(seconds=eff_window)
        related = db.scalars(
            select(SecurityEvent).where(
                SecurityEvent.owner_user_id == current_user.id,
                SecurityEvent.src_ip == event.src_ip,
                SecurityEvent.timestamp >= cutoff,
            )
        ).all()
        if len(related) >= eff_threshold:
            severity = "high" if len(related) >= eff_threshold * 2 else "medium"
            if any(e.ioc_matches for e in related):
                severity = "critical"
            _upsert_open_alert(
                db,
                owner_user_id=current_user.id,
                title="Repeated activity from source IP",
                severity=severity,
                source_ip=event.src_ip,
                count=len(related),
                reason=f"{len(related)} events from {event.src_ip} within {eff_window} seconds.",
                event_ids=[str(e.id) for e in related],
            )

    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.soc_event_ingested,
        resource_type="security_event",
        resource_id=event_id_str,
        outcome=AuditOutcome.success,
        details={"event_type": event.event_type, "ioc_match_count": len(matches)},
    )
    db.commit()
    db.refresh(event)
    return event


def list_events(
    db: Session, *, current_user: User, limit: int = 100
) -> list[SecurityEvent]:
    """List recent ingested events visible to current_user."""
    stmt = select(SecurityEvent)
    if current_user.role not in (UserRole.reviewer, UserRole.admin):
        stmt = stmt.where(SecurityEvent.owner_user_id == current_user.id)
    return list(
        db.scalars(
            stmt.order_by(SecurityEvent.ingested_at.desc()).limit(limit)
        ).all()
    )


def list_alerts(
    db: Session, *, current_user: User, status_filter: str | None = None
) -> list[SocAlert]:
    """List correlated alerts visible to current_user."""
    stmt = select(SocAlert)
    if current_user.role not in (UserRole.reviewer, UserRole.admin):
        stmt = stmt.where(SocAlert.owner_user_id == current_user.id)
    if status_filter is not None:
        stmt = stmt.where(SocAlert.status == status_filter)
    return list(
        db.scalars(stmt.order_by(SocAlert.created_at.desc())).all()
    )


def update_alert_status(
    db: Session, *, alert_id: uuid.UUID, current_user: User, new_status: str
) -> SocAlert:
    """Update an alert's lifecycle status (open / investigating / closed)."""
    alert = db.get(SocAlert, alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found."
        )
    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)
    if alert.owner_user_id != current_user.id and not is_privileged:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found."
        )

    alert.status = new_status
    record_audit_event(
        db,
        actor_user_id=current_user.id,
        action=AuditAction.soc_alert_updated,
        resource_type="soc_alert",
        resource_id=str(alert.id),
        outcome=AuditOutcome.success,
        details={"status": new_status},
    )
    db.commit()
    db.refresh(alert)
    return alert


def get_dashboard(db: Session, *, current_user: User) -> dict:
    """Return SOC dashboard metrics scoped to current_user."""
    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)

    ev_count_stmt = select(func.count()).select_from(SecurityEvent)
    ioc_count_stmt = select(func.count()).select_from(LocalIoc)
    alerts_stmt = select(SocAlert)

    if not is_privileged:
        ev_count_stmt = ev_count_stmt.where(
            SecurityEvent.owner_user_id == current_user.id
        )
        ioc_count_stmt = ioc_count_stmt.where(
            LocalIoc.owner_user_id == current_user.id
        )
        alerts_stmt = alerts_stmt.where(SocAlert.owner_user_id == current_user.id)

    total_events = db.scalar(ev_count_stmt) or 0
    ioc_count = db.scalar(ioc_count_stmt) or 0
    all_alerts = list(
        db.scalars(alerts_stmt.order_by(SocAlert.created_at.desc())).all()
    )
    open_alerts = [a for a in all_alerts if a.status != "closed"]
    severity_counts = {
        s: sum(1 for a in open_alerts if a.severity == s) for s in SEVERITY_RANK
    }

    return {
        "total_events": total_events,
        "open_alerts": len(open_alerts),
        "severity": severity_counts,
        "ioc_count": ioc_count,
        "recent_alerts": all_alerts[:8],
    }


def generate_summary_report(
    db: Session, *, current_user: User, hours: int = 24
) -> dict:
    """Export a time-bounded JSON incident report for analyst review."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    is_privileged = current_user.role in (UserRole.reviewer, UserRole.admin)

    ev_stmt = select(SecurityEvent).where(SecurityEvent.timestamp >= since)
    al_stmt = select(SocAlert)
    if not is_privileged:
        ev_stmt = ev_stmt.where(SecurityEvent.owner_user_id == current_user.id)
        al_stmt = al_stmt.where(SocAlert.owner_user_id == current_user.id)

    events = list(
        db.scalars(ev_stmt.order_by(SecurityEvent.timestamp.desc())).all()
    )
    event_id_set = {str(e.id) for e in events}
    all_alerts = list(
        db.scalars(al_stmt.order_by(SocAlert.created_at.desc())).all()
    )
    matching_alerts = [
        a for a in all_alerts if event_id_set.intersection(a.event_ids or [])
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "hours": hours,
        "event_count": len(events),
        "alert_count": len(matching_alerts),
        "events": events,
        "alerts": matching_alerts,
    }
