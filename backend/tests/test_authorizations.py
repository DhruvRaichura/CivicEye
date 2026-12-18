from datetime import datetime, timedelta, timezone
import json
from sqlalchemy import select

from app.models.audit_log import AuditLog
from app.models.enums import AuditAction
from tests.conftest import auth_headers_for


def _auth_payload(domain="app.example.org", idempotency_key=None):
    now = datetime.now(timezone.utc)
    return {
        "granted_by": "Jane Doe (CISO)",
        "grantor_role": "Chief Information Security Officer",
        "restrictions": "No destructive payloads.",
        "valid_from": (now - timedelta(minutes=5)).isoformat(),
        "valid_until": (now + timedelta(days=7)).isoformat(),
        "idempotency_key": idempotency_key,
        "scopes": [
            {
                "host_pattern": domain,
                "path_prefix": "/account",
                "test_type": "safe_http_checks",
                "max_requests_per_minute": 60,
            }
        ],
    }


def test_authorization_full_lifecycle_and_default_deny(
    client, db_session, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)

    # 1. Register target (must NOT be authorized yet)
    target_resp = client.post(
        "/api/v1/targets",
        json={"domain": "app.example.org"},
        headers=owner_headers,
    )
    assert target_resp.status_code == 201
    target_id = target_resp.json()["id"]

    # Policy check before any authorization -> DENY
    check_missing = client.post(
        f"/api/v1/targets/{target_id}/policy-check",
        json={
            "requested_url": "https://app.example.org/account/profile",
            "requested_test_type": "safe_http_checks",
        },
        headers=owner_headers,
    )
    assert check_missing.status_code == 200
    assert check_missing.json() == {
        "allowed": False,
        "reason": "authorization_missing",
    }

    # 2. Submit authorization with evidence file -> starts as pending
    payload_json = json.dumps(_auth_payload(idempotency_key="idem-001"))
    sub_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        data={"payload": payload_json},
        files={
            "evidence_file": (
                "signed-letter.pdf",
                b"%PDF-1.4 mock signed authorization letter",
                "application/pdf",
            )
        },
        headers=owner_headers,
    )
    assert sub_resp.status_code == 201
    auth_data = sub_resp.json()
    auth_id = auth_data["id"]
    assert auth_data["status"] == "pending"
    assert auth_data["evidence_ref"].startswith("evidence://")
    assert len(auth_data["evidence_checksum"]) == 64

    # Idempotency retry returns same record without duplicating
    retry_resp = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        data={"payload": payload_json},
        files={
            "evidence_file": (
                "signed-letter.pdf",
                b"%PDF-1.4 mock signed authorization letter",
                "application/pdf",
            )
        },
        headers=owner_headers,
    )
    assert retry_resp.status_code == 201
    assert retry_resp.json()["id"] == auth_id

    # Owner cannot self-approve (403)
    self_approve = client.post(
        f"/api/v1/authorizations/{auth_id}/approve",
        json={"review_notes": "Self-approving"},
        headers=owner_headers,
    )
    assert self_approve.status_code == 403

    # 3. Reviewer approves -> status becomes active
    approve_resp = client.post(
        f"/api/v1/authorizations/{auth_id}/approve",
        json={"review_notes": "Verified signed PDF."},
        headers=reviewer_headers,
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["status"] == "active"

    # Policy check now ALLOWS in-scope URL and DENIES out-of-scope URL
    check_allowed = client.post(
        f"/api/v1/targets/{target_id}/policy-check",
        json={
            "requested_url": "https://app.example.org/account/settings",
            "requested_test_type": "safe_http_checks",
        },
        headers=owner_headers,
    )
    assert check_allowed.json() == {"allowed": True, "reason": "authorized"}

    check_out_of_scope = client.post(
        f"/api/v1/targets/{target_id}/policy-check",
        json={
            "requested_url": "https://app.example.org/admin",
            "requested_test_type": "safe_http_checks",
        },
        headers=owner_headers,
    )
    assert check_out_of_scope.json() == {
        "allowed": False,
        "reason": "path_out_of_scope",
    }

    # 4. Revoke authorization -> immediately blocks future checks
    revoke_resp = client.post(
        f"/api/v1/authorizations/{auth_id}/revoke",
        json={"reason": "Testing window ended early."},
        headers=owner_headers,
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == "revoked"

    check_after_revoke = client.post(
        f"/api/v1/targets/{target_id}/policy-check",
        json={
            "requested_url": "https://app.example.org/account/settings",
            "requested_test_type": "safe_http_checks",
        },
        headers=owner_headers,
    )
    assert check_after_revoke.json() == {
        "allowed": False,
        "reason": "authorization_missing",
    }

    # Audit trail recorded all lifecycle events
    actions = [row.action for row in db_session.scalars(select(AuditLog)).all()]
    assert AuditAction.authorization_submitted.value in actions
    assert AuditAction.authorization_approved.value in actions
    assert AuditAction.authorization_revoked.value in actions
    assert AuditAction.access_denied.value in actions


def test_reviewer_can_reject_authorization(client, owner_user, reviewer_user):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)

    target_id = client.post(
        "/api/v1/targets",
        json={"domain": "reject.example.org"},
        headers=owner_headers,
    ).json()["id"]

    auth_id = client.post(
        f"/api/v1/targets/{target_id}/authorizations",
        data={"payload": json.dumps(_auth_payload(domain="reject.example.org"))},
        files={"evidence_file": ("note.txt", b"incomplete note", "text/plain")},
        headers=owner_headers,
    ).json()["id"]

    reject_resp = client.post(
        f"/api/v1/authorizations/{auth_id}/reject",
        json={"review_notes": "Missing grantor signature."},
        headers=reviewer_headers,
    )
    assert reject_resp.status_code == 200
    assert reject_resp.json()["status"] == "rejected"
