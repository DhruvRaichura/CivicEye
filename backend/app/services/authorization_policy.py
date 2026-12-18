from dataclasses import dataclass
from datetime import datetime, timezone

from app.models.enums import ScanProfile, TargetStatus, TestType
from app.services.scope_policy import evaluate_authorization

PROFILE_TO_TEST_TYPE: dict[ScanProfile, TestType] = {
    ScanProfile.zap_baseline_passive: TestType.passive,
    ScanProfile.zap_safe_http: TestType.safe_http_checks,
    ScanProfile.zap_active_lab: TestType.intrusive_testing,
}

REASON_MAP: dict[str, str] = {
    "target_not_active": "TARGET_NOT_ACTIVE",
    "authorization_missing": "AUTHORIZATION_MISSING",
    "authorization_not_active": "AUTHORIZATION_NOT_ACTIVE",
    "authorization_not_yet_valid": "AUTHORIZATION_OUT_OF_WINDOW",
    "authorization_expired": "AUTHORIZATION_OUT_OF_WINDOW",
    "https_required": "HTTPS_REQUIRED",
    "userinfo_not_allowed": "INVALID_TARGET_URL",
    "invalid_port": "INVALID_TARGET_URL",
    "non_standard_port_not_allowed": "TARGET_OUT_OF_SCOPE",
    "ip_literal_not_allowed": "TARGET_OUT_OF_SCOPE",
    "invalid_host": "TARGET_OUT_OF_SCOPE",
    "invalid_url": "INVALID_TARGET_URL",
    "invalid_path": "TARGET_OUT_OF_SCOPE",
    "private_or_reserved_ip_not_allowed": "PROHIBITED_DESTINATION_IP",
    "host_out_of_scope": "TARGET_OUT_OF_SCOPE",
    "test_type_not_allowed": "TEST_TYPE_NOT_ALLOWED",
    "path_out_of_scope": "TARGET_OUT_OF_SCOPE",
    "outside_time_window": "AUTHORIZATION_OUT_OF_WINDOW",
    "rate_limit_exceeded": "RATE_LIMIT_EXCEEDED",
    "authorized": "AUTHORIZED",
}


@dataclass(frozen=True)
class ScanDecision:
    """Structured allow/deny decision with stable reason code for scan orchestration."""

    allowed: bool
    reason_code: str


def authorize_scan(
    target,
    authorization,
    profile: ScanProfile | str,
    now: datetime | None = None,
    *,
    target_url: str | None = None,
    resolved_ips: list[str] | None = None,
) -> ScanDecision:
    """
    Fail-closed authorization gate for scan jobs.

    Evaluates target state, authorization lifecycle, validity window, host/path scope,
    profile-to-test-type mapping, lab-mode requirements, and resolved IP safety.
    """
    try:
        if target is None:
            return ScanDecision(False, "TARGET_NOT_FOUND")

        if authorization is None:
            return ScanDecision(False, "AUTHORIZATION_MISSING")

        if getattr(authorization, "target_id", None) != getattr(target, "id", None):
            return ScanDecision(False, "AUTHORIZATION_TARGET_MISMATCH")

        profile_enum = (
            profile if isinstance(profile, ScanProfile) else ScanProfile(str(profile))
        )
        required_test_type = PROFILE_TO_TEST_TYPE.get(profile_enum)
        if required_test_type is None:
            return ScanDecision(False, "PROFILE_NOT_ALLOWLISTED")

        is_lab = bool(getattr(target, "is_lab_target", False))
        if profile_enum == ScanProfile.zap_active_lab and not is_lab:
            return ScanDecision(False, "LAB_TARGET_REQUIRED")

        scheme = "http" if is_lab else "https"
        effective_url = target_url or f"{scheme}://{target.canonical_domain}/"
        effective_now = now or datetime.now(timezone.utc)

        target_status = getattr(target, "status", TargetStatus.registered)
        decision = evaluate_authorization(
            authorization,
            effective_url,
            required_test_type,
            now=effective_now,
            target_status=target_status,
            allow_http_for_lab=is_lab,
            resolved_ips=resolved_ips,
        )
        reason_code = REASON_MAP.get(decision.reason, "POLICY_DENIED")
        return ScanDecision(decision.allowed, reason_code)
    except Exception:
        # Fail closed on any unexpected policy evaluation error
        return ScanDecision(False, "POLICY_EVALUATION_ERROR")
