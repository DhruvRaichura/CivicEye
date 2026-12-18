from datetime import datetime, timedelta, timezone
import json
import uuid
import pytest

from app.models.enums import ScanJobStatus
from app.scanners.base import ScanCancelledError
from app.workers.scan_worker import execute_scan_job
from tests.conftest import auth_headers_for


class FakeZapSuccessAdapter:
    async def run_scan(self, target_url, profile, timeout_seconds, *, cancellation_check=None):
        alerts = [
            {
                "pluginId": "10021",
                "name": "X-Content-Type-Options Header Missing",
                "riskcode": "1",
                "confidence": "Medium",
                "url": f"{target_url}login",
                "param": "",
                "desc": "<p>The Anti-MIME-Sniffing header is not set.</p>",
                "evidence": "Authorization: Bearer supersecret123",
            }
        ]
        return {
            "report_bytes": json.dumps({"alerts": alerts}).encode("utf-8"),
            "alerts": alerts,
        }


class FakeTimeoutAdapter:
    async def run_scan(self, target_url, profile, timeout_seconds, *, cancellation_check=None):
        raise TimeoutError("Timed out")


class FakeCancelAdapter:
    async def run_scan(self, target_url, profile, timeout_seconds, *, cancellation_check=None):
        raise ScanCancelledError("Cancelled")


def _setup_approved_lab_scan(client, owner_headers, reviewer_headers, domain="juice-shop.local"):
    target = client.post(
        "/api/v1/targets",
        json={"domain": domain, "is_lab_target": True},
        headers=owner_headers,
    ).json()
    now = datetime.now(timezone.utc)
    auth = client.post(
        f"/api/v1/targets/{target['id']}/authorizations",
        data={
            "payload": json.dumps(
                {
                    "granted_by": "Lab Admin",
                    "grantor_role": "Owner",
                    "valid_from": (now - timedelta(minutes=5)).isoformat(),
                    "valid_until": (now + timedelta(hours=2)).isoformat(),
                    "scopes": [
                        {
                            "host_pattern": domain,
                            "path_prefix": "/",
                            "test_type": "passive",
                            "max_requests_per_minute": 60,
                        }
                    ],
                }
            )
        },
        files={"evidence_file": ("lab.txt", b"lab", "text/plain")},
        headers=owner_headers,
    ).json()
    client.post(
        f"/api/v1/authorizations/{auth['id']}/approve",
        json={"review_notes": "Approved"},
        headers=reviewer_headers,
    )
    scan = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": auth["id"],
            "scan_profile": "zap_baseline_passive",
            "idempotency_key": f"scan-{domain}",
        },
        headers=owner_headers,
    )
    assert scan.status_code == 201
    return scan.json()["id"]


@pytest.mark.anyio
async def test_scan_lifecycle_complete_findings_and_report_access(
    client, db_session, owner_user, other_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    other_headers = auth_headers_for(other_user)
    reviewer_headers = auth_headers_for(reviewer_user)

    job_id_str = _setup_approved_lab_scan(client, owner_headers, reviewer_headers)
    job = await execute_scan_job(
        db_session, uuid.UUID(job_id_str), FakeZapSuccessAdapter()
    )
    assert job.status == ScanJobStatus.completed

    # Owner can list findings and see sanitized evidence
    findings_resp = client.get(
        f"/api/v1/scans/{job_id_str}/findings", headers=owner_headers
    )
    assert findings_resp.status_code == 200
    findings = findings_resp.json()["items"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "low"
    assert findings[0]["review_status"] == "needs_review"
    assert "supersecret123" not in findings[0]["evidence_summary"]

    # Owner can download report
    report_resp = client.get(
        f"/api/v1/scans/{job_id_str}/report", headers=owner_headers
    )
    assert report_resp.status_code == 200
    assert b"10021" in report_resp.content

    # Unauthorized user gets 403 and no evidence bytes leaked
    unauth_report = client.get(
        f"/api/v1/scans/{job_id_str}/report", headers=other_headers
    )
    assert unauth_report.status_code == 403
    assert b"10021" not in unauth_report.content


@pytest.mark.anyio
async def test_worker_timeout_marks_job_failed(
    client, db_session, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)
    job_id_str = _setup_approved_lab_scan(
        client, owner_headers, reviewer_headers, domain="timeout.local"
    )
    job = await execute_scan_job(
        db_session, uuid.UUID(job_id_str), FakeTimeoutAdapter()
    )
    assert job.status == ScanJobStatus.failed
    assert job.error_code == "WORKER_TIMEOUT"


@pytest.mark.anyio
async def test_worker_cancellation_marks_job_cancelled(
    client, db_session, owner_user, reviewer_user
):
    owner_headers = auth_headers_for(owner_user)
    reviewer_headers = auth_headers_for(reviewer_user)
    job_id_str = _setup_approved_lab_scan(
        client, owner_headers, reviewer_headers, domain="cancel.local"
    )
    job = await execute_scan_job(
        db_session, uuid.UUID(job_id_str), FakeCancelAdapter()
    )
    assert job.status == ScanJobStatus.cancelled
