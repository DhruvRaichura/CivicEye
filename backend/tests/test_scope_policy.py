from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.services.scope_policy import evaluate_authorization, validate_redirect_target


def make_auth(
    status="active",
    *,
    valid_from_offset=timedelta(minutes=-5),
    valid_until_offset=timedelta(hours=1),
    host_pattern="app.example.org",
    path_prefix="/",
    test_type="safe_http_checks",
    max_requests_per_minute=60,
    time_window_start=None,
    time_window_end=None,
):
    now = datetime.now(timezone.utc)
    scope = SimpleNamespace(
        host_pattern=host_pattern,
        path_prefix=path_prefix,
        test_type=test_type,
        max_requests_per_minute=max_requests_per_minute,
        time_window_start=time_window_start,
        time_window_end=time_window_end,
    )
    return SimpleNamespace(
        status=status,
        valid_from=now + valid_from_offset,
        valid_until=now + valid_until_offset,
        scopes=[scope],
    )


def test_missing_authorization_is_denied():
    result = evaluate_authorization(
        None, "https://app.example.org/", "safe_http_checks"
    )
    assert result.allowed is False
    assert result.reason == "authorization_missing"


def test_pending_authorization_is_denied():
    result = evaluate_authorization(
        make_auth(status="pending"),
        "https://app.example.org/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "authorization_not_active"


def test_revoked_authorization_is_denied():
    result = evaluate_authorization(
        make_auth(status="revoked"),
        "https://app.example.org/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "authorization_not_active"


def test_future_authorization_is_denied():
    result = evaluate_authorization(
        make_auth(
            valid_from_offset=timedelta(minutes=10),
            valid_until_offset=timedelta(hours=2),
        ),
        "https://app.example.org/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "authorization_not_yet_valid"


def test_expired_authorization_is_denied():
    result = evaluate_authorization(
        make_auth(
            valid_from_offset=timedelta(hours=-2),
            valid_until_offset=timedelta(minutes=-1),
        ),
        "https://app.example.org/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "authorization_expired"


def test_exact_authorized_host_and_path_is_allowed():
    result = evaluate_authorization(
        make_auth(path_prefix="/account"),
        "https://app.example.org/account/profile",
        "safe_http_checks",
    )
    assert result.allowed is True
    assert result.reason == "authorized"


def test_deceptive_or_sibling_host_is_denied():
    auth = make_auth()
    for deceptive_url in (
        "https://app.example.org.attacker.test/",
        "https://evil-app.example.org/",
        "https://sub.app.example.org/",
        "https://other.example.org/",
    ):
        result = evaluate_authorization(auth, deceptive_url, "safe_http_checks")
        assert result.allowed is False
        assert result.reason == "host_out_of_scope"


def test_path_outside_permitted_prefix_is_denied():
    result = evaluate_authorization(
        make_auth(path_prefix="/account"),
        "https://app.example.org/admin/users",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "path_out_of_scope"


def test_path_traversal_is_denied():
    result = evaluate_authorization(
        make_auth(path_prefix="/account"),
        "https://app.example.org/account/../admin",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "invalid_path"


def test_test_type_not_allowed_is_denied():
    result = evaluate_authorization(
        make_auth(test_type="passive"),
        "https://app.example.org/",
        "intrusive_testing",
    )
    assert result.allowed is False
    assert result.reason == "test_type_not_allowed"


def test_http_url_denied_when_https_required():
    result = evaluate_authorization(
        make_auth(),
        "http://app.example.org/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "https_required"


def test_userinfo_in_url_is_denied():
    result = evaluate_authorization(
        make_auth(),
        "https://user:pass@app.example.org/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "userinfo_not_allowed"


def test_non_standard_port_is_denied():
    result = evaluate_authorization(
        make_auth(),
        "https://app.example.org:8443/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "non_standard_port_not_allowed"


def test_ip_literal_is_denied():
    result = evaluate_authorization(
        make_auth(),
        "https://127.0.0.1/",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "ip_literal_not_allowed"


def test_private_resolved_ip_is_denied():
    result = evaluate_authorization(
        make_auth(),
        "https://app.example.org/",
        "safe_http_checks",
        resolved_ips=["10.0.0.5"],
    )
    assert result.allowed is False
    assert result.reason == "private_or_reserved_ip_not_allowed"


def test_redirect_to_another_host_is_denied():
    result = validate_redirect_target(
        make_auth(),
        "https://evil.example.org/callback",
        "https://app.example.org/login",
        "safe_http_checks",
    )
    assert result.allowed is False
    assert result.reason == "host_out_of_scope"


def test_redirect_within_scope_is_allowed():
    result = validate_redirect_target(
        make_auth(path_prefix="/account"),
        "/account/settings",
        "https://app.example.org/account/",
        "safe_http_checks",
    )
    assert result.allowed is True


def test_time_window_enforcement():
    now_inside = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
    now_outside = datetime(2026, 12, 18, 20, 0, tzinfo=timezone.utc)
    auth = SimpleNamespace(
        status="active",
        valid_from=datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc),
        valid_until=datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc),
        scopes=[
            SimpleNamespace(
                host_pattern="app.example.org",
                path_prefix="/",
                test_type="safe_http_checks",
                max_requests_per_minute=60,
                time_window_start="09:00",
                time_window_end="17:00",
            )
        ],
    )
    assert (
        evaluate_authorization(
            auth, "https://app.example.org/", "safe_http_checks", now=now_inside
        ).allowed
        is True
    )
    outside = evaluate_authorization(
        auth, "https://app.example.org/", "safe_http_checks", now=now_outside
    )
    assert outside.allowed is False
    assert outside.reason == "outside_time_window"


def test_rate_limit_enforcement():
    result = evaluate_authorization(
        make_auth(max_requests_per_minute=30),
        "https://app.example.org/",
        "safe_http_checks",
        requested_rate_per_minute=60,
    )
    assert result.allowed is False
    assert result.reason == "rate_limit_exceeded"
