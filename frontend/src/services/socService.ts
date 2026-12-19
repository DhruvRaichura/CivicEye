import api from "./api";
import type {
  EventIn,
  IocIn,
  SecurityEvent,
  SocAlert,
  SocAlertStatus,
  SocDashboard,
} from "../types/soc";

export async function getSocDashboard(): Promise<SocDashboard> {
  const { data } = await api.get<SocDashboard>("/api/v1/soc/dashboard");
  return data;
}

export async function listSocEvents(limit = 50): Promise<SecurityEvent[]> {
  const { data } = await api.get<SecurityEvent[]>("/api/v1/soc/events", {
    params: { limit },
  });
  return data;
}

export async function ingestSocEvent(payload: EventIn): Promise<SecurityEvent> {
  const { data } = await api.post<SecurityEvent>("/api/v1/soc/events", payload);
  return data;
}

export async function addSocIoc(payload: IocIn): Promise<void> {
  await api.post("/api/v1/soc/iocs", payload);
}

export async function updateSocAlertStatus(
  alertId: string,
  status: SocAlertStatus
): Promise<SocAlert> {
  const { data } = await api.patch<SocAlert>(
    `/api/v1/soc/alerts/${alertId}`,
    { status }
  );
  return data;
}

export async function downloadSocSummaryReport(hours = 24): Promise<Blob> {
  const { data } = await api.get<Blob>("/api/v1/soc/reports/summary", {
    params: { hours },
    responseType: "blob",
  });
  return data;
}
