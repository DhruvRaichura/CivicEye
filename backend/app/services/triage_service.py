from app.models.finding import Finding
from app.services.dedup_service import compute_candidate_fingerprint
from app.services.nvd_service import NvdEnrichment
from app.services.retrieval_service import retrieve_references
from app.services.risk_service import calculate_risk

MODEL_VERSION = "deterministic-advisory-v1"
PROMPT_VERSION = "triage-prompt-v1"

RECOMMENDATIONS = [
    "Validate the scanner alert and evidence manually before treating it as confirmed.",
    "Identify the affected component and verify its deployed version against the vendor advisory.",
    "Apply a vendor-supported fix or mitigation through the normal change-control process.",
    "Retest only within the currently approved target scope and authorization.",
]


def run_advisory_triage(
    finding: Finding,
    *,
    enrichment: NvdEnrichment | None = None,
    known_exploited: bool = False,
    target_domain: str = "",
) -> dict:
    """
    Generate a grounded, advisory-only triage assessment.

    Never auto-confirms findings, never triggers scans, and never emits unverified URLs.
    """
    score, priority, reasons = calculate_risk(
        finding,
        cvss_score=enrichment.cvss_score if enrichment else None,
        known_exploited=known_exploited,
    )
    if finding.evidence_ref:
        reasons.append(
            "An evidence reference is attached; inspect it using access-controlled evidence handling."
        )

    all_cwes = sorted(
        set(finding.cwe_ids or []) | set(enrichment.weaknesses if enrichment else [])
    )
    refs = retrieve_references(enrichment, all_cwes)
    summary = (
        f"{finding.title}: {priority.upper()} review priority (score {score}/100). "
        "This is a prioritization aid, not proof of exploitability or a verified vulnerability."
    )
    review_status = (
        finding.review_status.value
        if hasattr(finding.review_status, "value")
        else str(finding.review_status)
    )

    return {
        "fingerprint": compute_candidate_fingerprint(finding, target_domain=target_domain),
        "priority": priority,
        "risk_score": score,
        "reasons": reasons,
        "summary": summary,
        "recommendations": RECOMMENDATIONS,
        "references": refs,
        "model_version": MODEL_VERSION,
        "prompt_version": PROMPT_VERSION,
        "analyst_review_status": review_status,
        "advisory_only": True,
    }
