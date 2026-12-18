from datetime import datetime, timedelta, timezone
import json
import uuid
import pytest

from app.models.authorization import Authorization
from app.models.enums import AuthorizationStatus, ScanJobStatus, ScanProfile
from app.models.scan_job import ScanJob
from app.workers.scan_worker import execute_scan_job
from tests.conftest import auth_headers_for


class SpyScannerAdapter:
    def __init__(self):
        self.called = False

    async def run_scan(self, target_url, profile, timeout_seconds, *, cancellation_check=None):
        self.called = True
        return {"report_bytes": b"{}", "alerts": []}


def _create_target_and_auth(
    client,
    owner_headers,
    reviewer_headers,
    *,
    domain="lab.example.org",
    is_lab_target=True,
    test_type="passive",
    path_prefix="/",
    approve=True,
):
    target = client.post(
        "/api/v1/targets",
        json={"domain": domain, "is_lab_target": is_lab_target},
        headers=owner_headers,
    ).json()

    now = datetime.now(timezone.utc)
    payload = {
        "granted_by": "Lab Owner",
        "grantor_role": "Owner",
        "valid_from": (now - timedelta(minutes=5)).isoformat(),
        "valid_until": (now + timedelta(hours=2)).isoformat(),
        "scopes": [
            {
                "host_pattern": domain,
                "path_prefix": path_prefix,
                "test_type": test_type,
                "max_requests_per_minute": 60,
            }
        ],
    }
    auth = client.post(
        f"/api/v1/targets/{target['id']}/authorizations",
        data={"payload": json.dumps(payload)},
        files={"evidence_file": ("lab.txt", b"approved lab", "text/plain")},
        headers=owner_headers,
    ).json()

    if approve:
        auth = client.post(
            f"/api/v1/authorizations/{auth['id']}/approve",
            json={"review_notes": "Approved"},
            headers=reviewer_headers,
        ).json()

    return target, auth


def test_scan_without_authorization_is_rejected_and_scanner_never_starts(
    client, owner_user
):
    headers = auth_headers_for(owner_user)
    target = client.post(
        "/api/v1/targets",
        json={"domain": "noauth.example.org", "is_lab_target": True},
        headers=headers,
    ).json()

    resp = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": None,
            "scan_profile": "zap_baseline_passive",
        },
        headers=headers,
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["reason_code"] == "AUTHORIZATION_MISSING"


def test_scan_with_pending_or_revoked_authorization_is_rejected(
    client, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)
    target, auth = _create_target_and_auth(
        client, owner_headers, reviewer_headers, approve=False
    )

    resp = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": auth["id"],
            "scan_profile": "zap_baseline_passive",
        },
        headers=owner_headers,
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["reason_code"] == "AUTHORIZATION_NOT_ACTIVE"


def test_scan_outside_scope_or_disallowed_profile_is_rejected(
    client, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)
    target, auth = _create_target_and_auth(
        client,
        owner_headers,
        reviewer_headers,
        domain="scoped.example.org",
        test_type="passive",
        path_prefix="/public",
    )

    # Disallowed path
    bad_path = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": auth["id"],
            "scan_profile": "zap_baseline_passive",
            "target_url": "http://scoped.example.org/admin",
        },
        headers=owner_headers,
    )
    assert bad_path.status_code == 403
    assert bad_path.json()["detail"]["reason_code"] == "TARGET_OUT_OF_SCOPE"

    # Disallowed profile (intrusive_testing not permitted)
    bad_profile = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": auth["id"],
            "scan_profile": "zap_active_lab",
            "target_url": "http://scoped.example.org/public",
        },
        headers=owner_headers,
    )
    assert bad_profile.status_code == 403
    assert bad_profile.json()["detail"]["reason_code"] == "TEST_TYPE_NOT_ALLOWED"


@pytest.mark.anyio
async def test_authorization_expires_while_queued_worker_refuses_to_start(
    client, db_session, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)
    target, auth = _create_target_and_auth(
        client, owner_headers, reviewer_headers, domain="expire.example.org"
    )

    create_resp = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": auth["id"],
            "scan_profile": "zap_baseline_passive",
        },
        headers=owner_headers,
    )
    assert create_resp.status_code == 201
    job_id = uuid.UUID(create_resp.json()["id"])

    # Simulate time advancing past valid_until while job sits in queue
    spy = SpyScannerAdapter()
    future_now = datetime.now(timezone.utc) + timedelta(days=5)
    job = await execute_scan_job(
        db_session,
        job_id,
        spy,
        now_provider=lambda: future_now,
    )
    assert spy.called is False
    assert job.status == ScanJobStatus.rejected
    assert job.policy_reason_code == "AUTHORIZATION_OUT_OF_WINDOW"


@pytest.mark.anyio
async def test_revoked_while_queued_worker_refuses_to_start(
    client, db_session, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)
    target, auth = _create_target_and_auth(
        client, owner_headers, reviewer_headers, domain="revokeq.example.org"
    )

    create_resp = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": auth["id"],
            "scan_profile": "zap_baseline_passive",
        },
        headers=owner_headers,
    )
    job_id = uuid.UUID(create_resp.json()["id"])

    # Revoke authorization before worker executes
    client.post(
        f"/api/v1/authorizations/{auth['id']}/revoke",
        json={"reason": "Revoked before execution"},
        headers=owner_headers,
    )

    spy = SpyScannerAdapter()
    job = await execute_scan_job(db_session, job_id, spy)
    assert spy.called is False
    assert job.status == ScanJobStatus.rejected
    assert job.policy_reason_code == "AUTHORIZATION_NOT_ACTIVE"
