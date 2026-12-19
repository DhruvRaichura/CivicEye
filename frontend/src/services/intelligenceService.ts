import api from "./api";
import type {
  FindingIntelligenceData,
  TriageResult,
} from "../types/intelligence";

export async function getFindingIntelligence(
  findingId: string
): Promise<FindingIntelligenceData> {
  const { data } = await api.get<FindingIntelligenceData>(
    `/api/v1/intelligence/findings/${findingId}`
  );
  return data;
}

export async function enrichFindingCves(findingId: string): Promise<void> {
  await api.post(`/api/v1/intelligence/enrich/${findingId}`);
}

export async function runFindingTriage(
  findingId: string
): Promise<TriageResult> {
  const { data } = await api.post<TriageResult>(
    `/api/v1/intelligence/triage/${findingId}`
  );
  return data;
}
