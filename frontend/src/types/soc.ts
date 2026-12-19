export type SocSeverity = "low" | "medium" | "high" | "critical";
export type SocAlertStatus = "open" | "investigating" | "closed";
export type IocIndicatorType = "ip" | "sha256" | "domain";

export interface SecurityEvent {
  id: string;
  owner_user_id: string;
  source: string;
  event_type: string;
  src_ip: string | null;
  dst_ip: string | null;
  username: string | null;
  file_hash: string | null;
  domain: string | null;
  message: string;
  severity: string;
  timestamp: string;
  ingested_at: string;
  ioc_matches: string[];
}

export interface EventIn {
  source: string;
  event_type: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  username?: string | null;
  file_hash?: string | null;
  domain?: string | null;
  message?: string;
  severity?: SocSeverity;
}

export interface IocIn {
  indicator_type: IocIndicatorType;
  value: string;
  confidence?: number;
  source?: string;
}

export interface SocAlert {
  id: string;
  owner_user_id: string;
  title: string;
  severity: string;
  status: SocAlertStatus;
  source_ip: string | null;
  event_count: number;
  reason: string;
  event_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface SocDashboard {
  total_events: number;
  open_alerts: number;
  severity: Record<string, number>;
  ioc_count: number;
  recent_alerts: SocAlert[];
}
