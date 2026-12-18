import api from "./api";
import type {
  Target,
  TargetCreateRequest,
  TargetListResponse,
  TargetStatus,
} from "../types/target";
import type { PolicyDecision, TestType } from "../types/authorization";

export async function listTargets(params?: {
  search?: string;
  status?: TargetStatus;
  limit?: number;
  offset?: number;
}): Promise<TargetListResponse> {
  const { data } = await api.get<TargetListResponse>("/api/v1/targets", {
    params,
  });
  return data;
}

export async function createTarget(
  payload: TargetCreateRequest
): Promise<Target> {
  const { data } = await api.post<Target>("/api/v1/targets", payload);
  return data;
}

export async function getTarget(targetId: string): Promise<Target> {
  const { data } = await api.get<Target>(`/api/v1/targets/${targetId}`);
  return data;
}

export async function archiveTarget(targetId: string): Promise<Target> {
  const { data } = await api.post<Target>(`/api/v1/targets/${targetId}/archive`);
  return data;
}

export async function checkTargetPolicy(
  targetId: string,
  requestedUrl: string,
  requestedTestType: TestType
): Promise<PolicyDecision> {
  const { data } = await api.post<PolicyDecision>(
    `/api/v1/targets/${targetId}/policy-check`,
    {
      requested_url: requestedUrl,
      requested_test_type: requestedTestType,
    }
  );
  return data;
}
