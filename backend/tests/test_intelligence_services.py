import uuid
from app.models.enums import FindingConfidence, FindingReviewStatus, FindingSeverity
from app.models.finding import Finding
from app.services.dedup_service import compute_candidate_fingerprint
from app.services.nvd_service import NvdEnrichment
from app.services.retrieval_service import is_allowed_reference_url, retrieve_references
from app.services.risk_service import calculate_risk
from app.services.triage_service import run_advisory_triage


def _make_finding(**overrides):
    defaults = dict(
        id=uuid.uuid4(),
        scan_job_id=uuid.uuid4(),
        scanner="owasp_zap",
        scanner_alert_id="10021",
        title="SQL Injection",
        description="Unsanitized query parameter",
        severity=FindingSeverity.high,
        confidence=FindingConfidence.high,
        affected_url="https://app.example.org/api/items",
        evidence_summary="error in SQL syntax",
        evidence_ref="private://reports/1.json",
        fingerprint="abc",
        review_status=FindingReviewStatus.needs_review,
        cve_ids=["CVE-2024-1234"],
        cwe_ids=["CWE-89"],
        asset_criticality="high",
        internet_exposed=True,
    )
    defaults.update(overrides)
    return Finding(**defaults)


def test_fingerprint_ignores_scan_id_and_evidence():
    f1 = _make_finding(scan_job_id=uuid.uuid4(), evidence_ref="private://reports/1.json")
    f2 = _make_finding(scan_job_id=uuid.uuid4(), evidence_ref="private://reports/2.json")
    assert compute_candidate_fingerprint(f1) == compute_candidate_fingerprint(f2)


def test_risk_score_bounds_and_kev_boost():
    f = _make_finding(
        severity=FindingSeverity.critical,
        confidence=FindingConfidence.high,
        asset_criticality="critical",
        internet_exposed=True,
    )
    score, priority, reasons = calculate_risk(f, cvss_score=9.8, known_exploited=True)
    assert 0 <= score <= 100
    assert priority == "critical"
    assert any("CISA KEV" in r for r in reasons)

    low_conf = _make_finding(
        severity=FindingSeverity.info,
        confidence=FindingConfidence.low,
        asset_criticality="low",
        internet_exposed=False,
    )
    low_score, low_prio, _ = calculate_risk(low_conf)
    assert low_score == 0
    assert low_prio == "low"


def test_retrieval_and_triage_guardrails():
    enrichment = NvdEnrichment(
        cve_id="CVE-2024-1234",
        description="SQL injection in query parser",
        cvss_score=9.1,
        cvss_severity="critical",
        references=["https://vendor.example.com/advisory"],
        weaknesses=["CWE-89"],
    )
    refs = retrieve_references(enrichment, ["CWE-89", "INVALID-CWE"])
    urls = [r["url"] for r in refs]
    assert "https://nvd.nist.gov/vuln/detail/CVE-2024-1234" in urls
    assert "https://cwe.mitre.org/data/definitions/89.html" in urls
    assert "https://owasp.org/www-project-web-security-testing-guide/" in urls
    assert is_allowed_reference_url("https://evil.attacker.test/phish") is False

    result = run_advisory_triage(
        _make_finding(), enrichment=enrichment, known_exploited=False
    )
    assert result["advisory_only"] is True
    assert "not proof of exploitability" in result["summary"]
    assert result["model_version"] == "deterministic-advisory-v1"
