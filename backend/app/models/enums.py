import enum


class UserRole(str, enum.Enum):
    """Application user roles for target ownership and authorization review."""

    user = "user"
    reviewer = "reviewer"
    admin = "admin"


class TargetStatus(str, enum.Enum):
    """Lifecycle status of a registered target asset."""

    registered = "registered"
    archived = "archived"


class AuthorizationStatus(str, enum.Enum):
    """Lifecycle status of an authorization record."""

    pending = "pending"
    active = "active"
    expired = "expired"
    revoked = "revoked"
    rejected = "rejected"


class TestType(str, enum.Enum):
    """Permitted security testing categories."""

    passive = "passive"
    safe_http_checks = "safe_http_checks"
    authenticated_testing = "authenticated_testing"
    intrusive_testing = "intrusive_testing"


class AuditOutcome(str, enum.Enum):
    """Outcome of an audited security-sensitive action."""

    success = "success"
    denied = "denied"
    failure = "failure"


class AuditAction(str, enum.Enum):
    """Audited security-sensitive event types."""

    target_created = "target_created"
    target_archived = "target_archived"
    authorization_submitted = "authorization_submitted"
    authorization_approved = "authorization_approved"
    authorization_rejected = "authorization_rejected"
    authorization_updated = "authorization_updated"
    authorization_revoked = "authorization_revoked"
    access_denied = "access_denied"
    scan_requested = "scan_requested"
    scan_rejected = "scan_rejected"
    scan_queued = "scan_queued"
    scan_started = "scan_started"
    scan_completed = "scan_completed"
    scan_failed = "scan_failed"
    scan_cancelled = "scan_cancelled"
    evidence_accessed = "evidence_accessed"
    intelligence_enriched = "intelligence_enriched"
    intelligence_triaged = "intelligence_triaged"
    soc_event_ingested = "soc_event_ingested"
    soc_ioc_added = "soc_ioc_added"
    soc_alert_updated = "soc_alert_updated"


class ScanJobStatus(str, enum.Enum):
    """Lifecycle status of a bounded scan job."""

    pending = "pending"
    authorizing = "authorizing"
    queued = "queued"
    running = "running"
    normalizing = "normalizing"
    completed = "completed"
    rejected = "rejected"
    cancelled = "cancelled"
    failed = "failed"


class ScanProfile(str, enum.Enum):
    """Allowlisted named scanner profiles."""

    zap_baseline_passive = "zap_baseline_passive"
    zap_safe_http = "zap_safe_http"
    zap_active_lab = "zap_active_lab"


class FindingSeverity(str, enum.Enum):
    """Normalized finding severity."""

    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class FindingConfidence(str, enum.Enum):
    """Normalized finding confidence, kept separate from severity."""

    false_positive = "false_positive"
    low = "low"
    medium = "medium"
    high = "high"
    confirmed = "confirmed"


class FindingReviewStatus(str, enum.Enum):
    """Human review lifecycle for normalized candidate findings."""

    needs_review = "needs_review"
    confirmed = "confirmed"
    false_positive = "false_positive"
    accepted_risk = "accepted_risk"
    remediated = "remediated"
