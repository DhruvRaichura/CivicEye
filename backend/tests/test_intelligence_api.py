from datetime import datetime, timedelta, timezone
import json
import uuid
import pytest
from sqlalchemy import select

from app.models.audit_log import AuditLog
from app.models.enums import AuditAction, FindingConfidence, FindingSeverity
from app.models.finding import Finding
from app.models.intelligence import CveRecord
from app.scanners.base import ScanCancelledError
from app.services.nvd_service import NvdEnrichment
from app.workers.scan_worker import execute_scan_job
from tests.conftest import auth_headers_for


class FakeFindingZapAdapter:
    async def run_scan(self, target_url, profile, timeout_seconds, *, cancellation_check=None):
        alerts = [
            {
                "pluginId": "40018",
                "name": "SQL Injection",
                "riskcode": "3",
                "confidence": "High",
                "cweid": "89",
                "url": f"{target_url}rest/products/search",
                "param": "q",
                "desc": "SQL injection possible.",
                "evidence": "SQLITE_ERROR",
            }
        ]
        return {
            "report_bytes": json.dumps({"alerts": alerts}).encode("utf-8"),
            "alerts": alerts,
        }


@pytest.mark.anyio
async def test_intelligence_enrich_triage_and_owner_isolation(
    client, db_session, owner_user, other_user, reviewer_user, monkeypatch
):
    owner_headers = auth_headers_for(owner_user)
    other_headers = auth_headers_for(other_user)
    reviewer_headers = auth_headers_for(reviewer_user)

    # Setup approved lab target + scan + finding
    target = client.post(
        "/api/v1/targets",
        json={"domain": "juice-shop.intel.local", "is_lab_target": True},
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
                            "host_pattern": "juice-shop.intel.local",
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
    scan_id = client.post(
        "/api/v1/scans",
        json={
            "target_id": target["id"],
            "authorization_id": auth["id"],
            "scan_profile": "zap_baseline_passive",
        },
        headers=owner_headers,
    ).json()["id"]

    await execute_scan_job(db_session, uuid.UUID(scan_id), FakeFindingZapAdapter())
    finding_id = client.get(
        f"/api/v1/scans/{scan_id}/findings", headers=owner_headers
    ).json()["items"][0]["id"]

    # Attach a CVE to the finding for NVD enrichment testing
    finding_row = db_session.get(Finding, uuid.UUID(finding_id))
    finding_row.cve_ids = ["CVE-2024-9999"]
    finding_row.internet_exposed = True
    db_session.commit()

    async def fake_lookup(cve_id: str):
        return NvdEnrichment(
            cve_id="CVE-2024-9999",
            description="Mock NVD description",
            cvss_score=9.8,
            cvss_severity="critical",
            references=["https://nvd.nist.gov/vuln/detail/CVE-2024-9999"],
            weaknesses=["CWE-89"],
        )

    monkeypatch.setattr("app.api.v1.endpoints.intelligence.nvd_client.lookup", fake_lookup)

    # Other user cannot enrich, triage, or read intelligence (non-disclosing 404)
    assert (
        client.post(
            f"/api/v1/intelligence/enrich/{finding_id}", headers=other_headers
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/intelligence/triage/{finding_id}", headers=other_headers
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/intelligence/findings/{finding_id}", headers=other_headers
        ).status_code
        == 404
    )

    # Owner enriches CVE -> cached in CveRecord
    enrich_resp = client.post(
        f"/api/v1/intelligence/enrich/{finding_id}", headers=owner_headers
    )
    assert enrich_resp.status_code == 200
    assert enrich_resp.json()["enrichments"][0]["cvss_score"] == 9.8

    # Owner runs triage -> persists occurrence + TriageRun
    triage_resp = client.post(
        f"/api/v1/intelligence/triage/{finding_id}", headers=owner_headers
    )
    assert triage_resp.status_code == 200
    triage_data = triage_resp.json()
    assert triage_data["advisory_only"] is True
    assert triage_data["risk_score"] >= 45

    # Owner reads combined intelligence
    intel_resp = client.get(
        f"/api/v1/intelligence/findings/{finding_id}", headers=owner_headers
    )
    assert intel_resp.status_code == 200
    intel_data = intel_resp.json()
    assert len(intel_data["occurrences"]) == 1
    assert intel_data["latest_triage"]["risk_score"] == triage_data["risk_score"]

    actions = [row.action for row in db_session.scalars(select(AuditLog)).all()]
    assert AuditAction.intelligence_enriched.value in actions
    assert AuditAction.intelligence_triaged.value in actions
