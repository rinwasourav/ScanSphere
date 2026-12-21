import { apiFetch, buildQuery } from "@/lib/api-client";
import type {
  Finding,
  FindingDetail,
  LifecycleStatus,
  VerificationStatus,
} from "@/types/api";

export interface FindingFilterParams {
  project_id?: string;
  target_id?: string;
  severity?: string;
  confidence?: string;
  lifecycle_status?: string;
  verification_status?: string;
  limit?: number;
  offset?: number;
}

export const findingsService = {
  list(params: FindingFilterParams = {}): Promise<Finding[]> {
    return apiFetch(`/api/backend/findings${buildQuery(params as Record<string, string | number | undefined>)}`);
  },

  get(findingId: string): Promise<FindingDetail> {
    return apiFetch(`/api/backend/findings/${encodeURIComponent(findingId)}`);
  },

  update(
    findingId: string,
    input: { lifecycle_status?: LifecycleStatus; verification_status?: VerificationStatus },
  ): Promise<Finding> {
    return apiFetch(`/api/backend/findings/${encodeURIComponent(findingId)}`, {
      method: "PATCH",
      body: JSON.stringify(input),
    });
  },
};
