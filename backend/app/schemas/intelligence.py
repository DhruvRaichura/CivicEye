from datetime import datetime
import uuid
from pydantic import BaseModel, Field


class CveEnrichmentRead(BaseModel):
    """Cached or freshly fetched NIST NVD CVE 2.0 enrichment."""

    cve_id: str
    description: str
    cvss_score: float | None = None
    cvss_severity: str = "unknown"
    published: str | None = None
    last_modified: str | None = None
    references: list[str] = []
    weaknesses: list[str] = []
    known_exploited: bool = False
    stale: bool = False
    fetched_at: datetime | None = None


class EnrichmentResponse(BaseModel):
    """Response from enriching a finding's linked CVEs."""

    finding_id: uuid.UUID
    enrichments: list[CveEnrichmentRead]


class ReferenceItem(BaseModel):
    """Verified external or knowledge-base reference."""

    source: str
    title: str
    url: str
    excerpt: str = ""


class TriageResponse(BaseModel):
    """Explainable, advisory-only triage output."""

    finding_id: uuid.UUID
    fingerprint: str
    priority: str
    risk_score: int = Field(ge=0, le=100)
    reasons: list[str]
    summary: str
    recommendations: list[str]
    references: list[ReferenceItem]
    model_version: str
    prompt_version: str
    analyst_review_status: str
    advisory_only: bool = True


class OccurrenceRead(BaseModel):
    """Retained occurrence of a finding across scans."""

    scan_job_id: uuid.UUID
    scanner_alert_id: str
    evidence_ref: str
    observed_at: datetime


class IntelligenceRead(BaseModel):
    """Combined intelligence view for a finding."""

    finding_id: uuid.UUID
    cve_ids: list[str]
    cwe_ids: list[str]
    cve_records: list[CveEnrichmentRead]
    occurrences: list[OccurrenceRead]
    latest_triage: TriageResponse | None = None
