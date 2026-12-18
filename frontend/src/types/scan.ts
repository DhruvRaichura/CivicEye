export type ScanJobStatus =
  | "pending"
  | "authorizing"
  | "queued"
  | "running"
  | "normalizing"
  | "completed"
  | "rejected"
  | "cancelled"
  | "failed";

export type ScanProfile =
  | "zap_baseline_passive"
  | "zap_safe_http"
  | "zap_active_lab";

export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical";
export type FindingConfidence =
  | "false_positive"
  | "low"
  | "medium"
  | "high"
  | "confirmed";
export type FindingReviewStatus =
  | "needs_review"
  | "confirmed"
  | "false_positive"
  | "accepted_risk"
  | "remediated";

export interface ScanEvent {
  id: string;
  event_type: string;
  actor_user_id: string | null;
  timestamp: string;
  details_json: Record<string, unknown> | null;
}

export interface ScanJob {
  id: string;
  target_id: string;
  authorization_id: string | null;
  requested_by_user_id: string;
  scan_profile: ScanProfile;
  target_url: string;
  status: ScanJobStatus;
  policy_reason_code: string;
  timeout_seconds: number;
  cancellation_requested: boolean;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  events?: ScanEvent[];
}

export interface ScanJobCreateInput {
  target_id: string;
  authorization_id: string | null;
  scan_profile: ScanProfile;
  target_url?: string;
  timeout_seconds?: number;
  idempotency_key?: string;
}

export interface ScanJobListResponse {
  items: ScanJob[];
  total: number;
  limit: number;
  offset: number;
}

export interface Finding {
  id: string;
  scan_job_id: string;
  scanner: string;
  scanner_alert_id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  affected_url: string;
  evidence_summary: string;
  evidence_ref: string | null;
  fingerprint: string;
  review_status: FindingReviewStatus;
  reviewer_notes: string | null;
  created_at: string;
}

export interface FindingListResponse {
  items: Finding[];
  total: number;
  limit: number;
  offset: number;
}
