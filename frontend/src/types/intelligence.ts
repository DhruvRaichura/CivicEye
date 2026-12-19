export interface IntelligenceReference {
  source: string;
  title: string;
  url: string;
  excerpt: string;
}

export interface CveEnrichment {
  cve_id: string;
  description: string;
  cvss_score: number | null;
  cvss_severity: string;
  published: string | null;
  last_modified: string | null;
  references: string[];
  weaknesses: string[];
  known_exploited: boolean;
  stale: boolean;
  fetched_at: string | null;
}

export interface TriageResult {
  finding_id: string;
  fingerprint: string;
  priority: string;
  risk_score: number;
  reasons: string[];
  summary: string;
  recommendations: string[];
  references: IntelligenceReference[];
  model_version: string;
  prompt_version: string;
  analyst_review_status: string;
  advisory_only: boolean;
}

export interface FindingOccurrenceItem {
  scan_job_id: string;
  scanner_alert_id: string;
  evidence_ref: string;
  observed_at: string;
}

export interface FindingIntelligenceData {
  finding_id: string;
  cve_ids: string[];
  cwe_ids: string[];
  cve_records: CveEnrichment[];
  occurrences: FindingOccurrenceItem[];
  latest_triage: TriageResult | null;
}
