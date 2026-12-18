import uuid
from sqlalchemy.orm import Session
from app.models.audit_log import AuditLog
from app.models.enums import AuditAction, AuditOutcome


def record_audit_event(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None,
    action: AuditAction | str,
    resource_type: str,
    resource_id: str,
    outcome: AuditOutcome | str,
    correlation_id: str | None = None,
    details: dict | None = None,
) -> AuditLog:
    """Append an immutable audit log entry. Never pass sensitive evidence content in details."""
    action_value = action.value if isinstance(action, AuditAction) else str(action)
    outcome_value = outcome.value if isinstance(outcome, AuditOutcome) else str(outcome)
    entry = AuditLog(
        actor_user_id=actor_user_id,
        action=action_value,
        resource_type=resource_type,
        resource_id=str(resource_id),
        outcome=outcome_value,
        correlation_id=correlation_id or str(uuid.uuid4()),
        details=details,
    )
    db.add(entry)
    return entry
