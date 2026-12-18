import api from "./api";
import type {
  FindingConfidence,
  FindingListResponse,
  FindingReviewStatus,
  FindingSeverity,
  ScanJob,
  ScanJobCreateInput,
  ScanJobListResponse,
  ScanJobStatus,
} from "../types/scan";

export async function createScanJob(
  payload: ScanJobCreateInput
): Promise<ScanJob> {
  const { data } = await api.post<ScanJob>("/api/v1/scans", payload);
  return data;
}

export async function listScanJobs(params?: {
  status?: ScanJobStatus;
  limit?: number;
  offset?: number;
}): Promise<ScanJobListResponse> {
  const { data } = await api.get<ScanJobListResponse>("/api/v1/scans", {
    params,
  });
  return data;
}

export async function getScanJob(scanId: string): Promise<ScanJob> {
  const { data } = await api.get<ScanJob>(`/api/v1/scans/${scanId}`);
  return data;
}

export async function cancelScanJob(scanId: string): Promise<ScanJob> {
  const { data } = await api.post<ScanJob>(`/api/v1/scans/${scanId}/cancel`);
  return data;
}

export async function listScanFindings(
  scanId: string,
  params?: {
    severity?: FindingSeverity;
    confidence?: FindingConfidence;
    review_status?: FindingReviewStatus;
    affected_url?: string;
    limit?: number;
    offset?: number;
  }
): Promise<FindingListResponse> {
  const { data } = await api.get<FindingListResponse>(
    `/api/v1/scans/${scanId}/findings`,
    { params }
  );
  return data;
}

export async function downloadScanReport(scanId: string): Promise<Blob> {
  const { data } = await api.get<Blob>(`/api/v1/scans/${scanId}/report`, {
    responseType: "blob",
  });
  return data;
}
