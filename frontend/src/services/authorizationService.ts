import api from "./api";
import type {
  Authorization,
  AuthorizationCreateInput,
  AuthorizationListResponse,
} from "../types/authorization";

export async function listTargetAuthorizations(
  targetId: string,
  params?: { limit?: number; offset?: number }
): Promise<AuthorizationListResponse> {
  const { data } = await api.get<AuthorizationListResponse>(
    `/api/v1/targets/${targetId}/authorizations`,
    { params }
  );
  return data;
}

export async function createAuthorization(
  targetId: string,
  payload: AuthorizationCreateInput,
  evidenceFile: File
): Promise<Authorization> {
  const formData = new FormData();
  formData.append("payload", JSON.stringify(payload));
  formData.append("evidence_file", evidenceFile);

  const { data } = await api.post<Authorization>(
    `/api/v1/targets/${targetId}/authorizations`,
    formData,
    { headers: { "Content-Type": "multipart/form-data" } }
  );
  return data;
}

export async function getAuthorization(
  authorizationId: string
): Promise<Authorization> {
  const { data } = await api.get<Authorization>(
    `/api/v1/authorizations/${authorizationId}`
  );
  return data;
}

export async function approveAuthorization(
  authorizationId: string,
  reviewNotes?: string
): Promise<Authorization> {
  const { data } = await api.post<Authorization>(
    `/api/v1/authorizations/${authorizationId}/approve`,
    { review_notes: reviewNotes || null }
  );
  return data;
}

export async function rejectAuthorization(
  authorizationId: string,
  reviewNotes?: string
): Promise<Authorization> {
  const { data } = await api.post<Authorization>(
    `/api/v1/authorizations/${authorizationId}/reject`,
    { review_notes: reviewNotes || null }
  );
  return data;
}

export async function revokeAuthorization(
  authorizationId: string,
  reason: string
): Promise<Authorization> {
  const { data } = await api.post<Authorization>(
    `/api/v1/authorizations/${authorizationId}/revoke`,
    { reason }
  );
  return data;
}
