from datetime import datetime, timedelta, timezone
import json
import uuid
import pytest

from app.models.enums import ScanJobStatus
from app.services.scope_policy import validate_redirect_target
from app.workers.scan_worker import execute_scan_job
from tests.conftest import auth_headers_for


class SpyScannerAdapter:
    def __init__(self):
        self.called = False

    async def run_scan(self, target_url, profile, timeout_seconds, *, cancellation_check=None):
        self.called = True
        return {"report_bytes": b"{}", "alerts": []}


@pytest.mark.anyio
async def test_dns_resolving_to_prohibited_ip_blocks_worker(
    client, db_session, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)

    # Non-lab external target must block private/metadata IPs
    target = client.post(
        "/api/v1/targets",
        json={"domain": "ext.example.org", "is_lab_target": False},
        headers=owner_headers,
    ).json()

    now = datetime.now(timezone.utc)
    auth = client.post(
        f"/api/v1/targets/{target['id']}/authorizations",
        data={
            "payload": json.dumps(
                {
                    "granted_by": "External Owner",
                    "grantor_role": "CISO",
                    "valid_from": (now - timedelta(minutes=5)).isoformat(),
                    "valid_until": (now + timedelta(hours=2)).isoformat(),
                    "scopes": [
                        {
                            "host_pattern": "ext.example.org",
                            "path_prefix": "/",
                            "test_type": "passive",
                            "max_requests_per_minute": 60,
                        }
                    ],
                }
            )
        },
        files={"evidence_file": ("auth.pdf", b"%PDF-1.4 ok", "application/pdf")},
        headers=owner_headers,
    ).json()

    client.post(
        f"/api/v1/authorizations/{auth['id']}/approve",
        json={"review_notes": "Approved"},
        headers=reviewer_headers,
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

    # Simulate DNS resolving to cloud metadata IP 169.254.169.254
    spy = SpyScannerAdapter()
    job = await execute_scan_job(
        db_session,
        job_id,
        spy,
        dns_resolver=lambda _host: ["169.254.169.254"],
    )
    assert spy.called is False
    assert job.status == ScanJobStatus.rejected
    assert job.policy_reason_code == "PROHIBITED_DESTINATION_IP"
