import uuid
from app.models.enums import FindingConfidence, FindingReviewStatus, FindingSeverity
from app.services.finding_normalizer import normalize_zap_alerts, sanitize_text


def test_duplicate_zap_alerts_are_deduplicated(db_session):
    scan_id = uuid.uuid4()
    alerts = [
        {
            "pluginId": "10021",
            "name": "Missing Header",
            "riskcode": "2",
            "confidence": "High",
            "url": "http://juice-shop:3000/api/Users",
            "param": "id",
            "desc": "<b>Header</b> missing",
            "evidence": "Cookie: session=abc123",
        },
        {
            "pluginId": "10021",
            "name": "Missing Header",
            "riskcode": "2",
            "confidence": "High",
            "url": "http://juice-shop:3000/api/Users?foo=bar",
            "param": "id",
            "desc": "<b>Header</b> missing",
            "evidence": "Cookie: session=xyz789",
        },
    ]
    findings = normalize_zap_alerts(
        db_session, scan_job_id=scan_id, alerts=alerts, evidence_ref="private://reports/1.json"
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == FindingSeverity.medium
    assert f.confidence == FindingConfidence.high
    assert f.review_status == FindingReviewStatus.needs_review
    assert "<b>" not in f.description
    assert "abc123" not in f.evidence_summary


def test_sanitize_text_redacts_secrets_and_jwts():
    raw = (
        "<script>alert(1)</script> "
        "Authorization: Bearer my.secret.token "
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    cleaned = sanitize_text(raw)
    assert "<script>" not in cleaned
    assert "my.secret.token" not in cleaned
    assert "eyJhbGci" not in cleaned
    assert "[REDACTED]" in cleaned
    assert "[REDACTED_JWT]" in cleaned
