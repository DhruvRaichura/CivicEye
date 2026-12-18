import type { AuthorizationStatus } from "./authorization";

export type TargetStatus = "registered" | "archived";

export interface Target {
  id: string;
  owner_user_id: string;
  canonical_domain: string;
  display_name: string | null;
  status: TargetStatus;
  is_lab_target: boolean;
  authorization_status: AuthorizationStatus | null;
  active_authorization_valid_until: string | null;
  created_at: string;
  updated_at: string;
}

export interface TargetCreateRequest {
  domain: string;
  display_name?: string | null;
  is_lab_target?: boolean;
}

export interface TargetListResponse {
  items: Target[];
  total: number;
  limit: number;
  offset: number;
}
