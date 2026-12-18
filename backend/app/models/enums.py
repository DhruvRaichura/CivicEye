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
