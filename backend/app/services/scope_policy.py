from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import posixpath
from urllib.parse import unquote, urljoin, urlsplit

from app.models.enums import TargetStatus


@dataclass(frozen=True)
class PolicyDecision:
    """Structured allow/deny decision from the authorization policy evaluator."""

    allowed: bool
    reason: str


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_host(raw_host: str) -> str | None:
    cleaned = raw_host.strip().lower().rstrip(".")
    if not cleaned:
        return None
    try:
        return cleaned.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if the IP address is private, loopback, link-local, multicast, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _normalize_path(raw_path: str) -> str | None:
    if "\x00" in raw_path:
        return None
    decoded = unquote(raw_path or "/")
    if "\x00" in decoded:
        return None
    segments = decoded.split("/")
    if ".." in segments:
        return None
    normalized = posixpath.normpath(decoded)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if decoded.endswith("/") and normalized != "/":
        normalized += "/"
    return normalized


def _within_time_window(
    now_utc: datetime, start_hhmm: str | None, end_hhmm: str | None
) -> bool:
    if not start_hhmm or not end_hhmm:
        return True
    current_hhmm = now_utc.strftime("%H:%M")
    if start_hhmm <= end_hhmm:
        return start_hhmm <= current_hhmm <= end_hhmm
    # Overnight UTC window (e.g., 22:00 to 04:00)
    return current_hhmm >= start_hhmm or current_hhmm <= end_hhmm


def _enum_val(value) -> str:
    return value.value if hasattr(value, "value") else str(value)


def evaluate_authorization(
    authorization,
    requested_url: str,
    requested_test_type,
    now: datetime | None = None,
    *,
    target_status: str | TargetStatus | None = None,
    allow_http_for_lab: bool = False,
    requested_rate_per_minute: int | None = None,
    resolved_ips: list[str] | None = None,
) -> PolicyDecision:
    """
    Default-deny policy evaluator.

    Returns ALLOW only when target is active, authorization is active and current,
    URL is valid HTTPS (unless lab mode), host is an exact allowlisted hostname,
    and at least one scope entry matches host, test type, path prefix, time window,
    and rate limit.
    """
    if target_status is not None and _enum_val(target_status) != TargetStatus.registered.value:
        return PolicyDecision(False, "target_not_active")

    if authorization is None:
        return PolicyDecision(False, "authorization_missing")

    if _enum_val(authorization.status) != "active":
        return PolicyDecision(False, "authorization_not_active")

    now_utc = _ensure_utc(now or datetime.now(timezone.utc))
    valid_from = _ensure_utc(authorization.valid_from)
    valid_until = _ensure_utc(authorization.valid_until)

    if now_utc < valid_from:
        return PolicyDecision(False, "authorization_not_yet_valid")

    if now_utc >= valid_until:
        return PolicyDecision(False, "authorization_expired")

    if not requested_url or "\x00" in requested_url:
        return PolicyDecision(False, "invalid_url")

    parsed = urlsplit(requested_url)
    scheme = parsed.scheme.lower()
    if scheme != "https" and not (allow_http_for_lab and scheme == "http"):
        return PolicyDecision(False, "https_required")

    if parsed.username is not None or parsed.password is not None:
        return PolicyDecision(False, "userinfo_not_allowed")

    try:
        port = parsed.port
    except ValueError:
        return PolicyDecision(False, "invalid_port")

    if port is not None and not allow_http_for_lab and port != 443:
        return PolicyDecision(False, "non_standard_port_not_allowed")

    raw_host = parsed.hostname or ""
    if _is_ip_literal(raw_host):
        return PolicyDecision(False, "ip_literal_not_allowed")

    host = _normalize_host(raw_host)
    if not host:
        return PolicyDecision(False, "invalid_host")

    if resolved_ips is not None and not allow_http_for_lab:
        if not resolved_ips or any(is_private_or_reserved_ip(ip) for ip in resolved_ips):
            return PolicyDecision(False, "private_or_reserved_ip_not_allowed")

    scopes = getattr(authorization, "scopes", None) or []
    host_scopes = [
        scope
        for scope in scopes
        if _normalize_host(scope.host_pattern) == host
    ]
    if not host_scopes:
        return PolicyDecision(False, "host_out_of_scope")

    req_type = _enum_val(requested_test_type)
    type_scopes = [
        scope for scope in host_scopes if _enum_val(scope.test_type) == req_type
    ]
    if not type_scopes:
        return PolicyDecision(False, "test_type_not_allowed")

    norm_path = _normalize_path(parsed.path or "/")
    if norm_path is None:
        return PolicyDecision(False, "invalid_path")

    path_scopes = [
        scope
        for scope in type_scopes
        if scope.path_prefix == "/"
        or norm_path == scope.path_prefix.rstrip("/")
        or norm_path.startswith(scope.path_prefix.rstrip("/") + "/")
    ]
    if not path_scopes:
        return PolicyDecision(False, "path_out_of_scope")

    window_scopes = [
        scope
        for scope in path_scopes
        if _within_time_window(
            now_utc,
            getattr(scope, "time_window_start", None),
            getattr(scope, "time_window_end", None),
        )
    ]
    if not window_scopes:
        return PolicyDecision(False, "outside_time_window")

    if requested_rate_per_minute is not None:
        rate_scopes = [
            scope
            for scope in window_scopes
            if requested_rate_per_minute <= getattr(scope, "max_requests_per_minute", 0)
        ]
        if not rate_scopes:
            return PolicyDecision(False, "rate_limit_exceeded")

    return PolicyDecision(True, "authorized")


def validate_redirect_target(
    authorization,
    redirect_location: str,
    original_url: str,
    requested_test_type,
    now: datetime | None = None,
    **kwargs,
) -> PolicyDecision:
    """Re-evaluate authorization for a redirect hop before following it."""
    if not redirect_location:
        return PolicyDecision(False, "invalid_redirect")
    resolved_url = urljoin(original_url, redirect_location)
    return evaluate_authorization(
        authorization,
        resolved_url,
        requested_test_type,
        now=now,
        **kwargs,
    )
