export type AuthorizationStatus =
  | "pending"
  | "active"
  | "expired"
  | "revoked"
  | "rejected";

export type TestType =
  | "passive"
  | "safe_http_checks"
  | "authenticated_testing"
  | "intrusive_testing";

export interface AuthorizationScope {
  id: string;
  host_pattern: string;
  path_prefix: string;
  test_type: TestType;
  max_requests_per_minute: number;
  time_window_start: string | null;
  time_window_end: string | null;
}

export interface AuthorizationScopeInput {
  host_pattern: string;
  path_prefix: string;
  test_type: TestType;
  max_requests_per_minute: number;
  time_window_start?: string | null;
  time_window_end?: string | null;
}

export interface Authorization {
  id: string;
  target_id: string;
  created_by_user_id: string;
  granted_by: string;
  grantor_role: string;
  restrictions: string | null;
  status: AuthorizationStatus;
  valid_from: string;
  valid_until: string;
  evidence_ref: string;
  evidence_filename: string;
  evidence_checksum: string;
  evidence_uploaded_at: string;
  evidence_uploaded_by: string;
  reviewed_by_user_id: string | null;
  reviewed_at: string | null;
  review_notes: string | null;
  revoked_by_user_id: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  created_at: string;
  updated_at: string;
  scopes: AuthorizationScope[];
}

export interface AuthorizationCreateInput {
  granted_by: string;
  grantor_role: string;
  restrictions?: string | null;
  valid_from: string;
  valid_until: string;
  scopes: AuthorizationScopeInput[];
  idempotency_key?: string;
}

export interface AuthorizationListResponse {
  items: Authorization[];
  total: number;
  limit: number;
  offset: number;
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
}
