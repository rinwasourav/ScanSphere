import { apiFetch, buildQuery } from "@/lib/api-client";
import type {
  Finding,
  Scan,
  ScanCancelResponse,
  ScanConfig,
  ScanJob,
  ScanProfile,
} from "@/types/api";

export interface ScanCreateInput {
  target_id: string;
  profile: ScanProfile;
  config?: Partial<ScanConfig>;
  idempotency_key?: string;
}

export const scansService = {
  list(params: {
    project_id?: string;
    target_id?: string;
    status?: string;
    limit?: number;
    offset?: number;
  } = {}): Promise<Scan[]> {
    return apiFetch(`/api/backend/scans${buildQuery(params)}`);
  },

  get(scanId: string): Promise<Scan> {
    return apiFetch(`/api/backend/scans/${encodeURIComponent(scanId)}`);
  },

  create(input: ScanCreateInput, idempotencyKey?: string): Promise<Scan> {
    const headers: Record<string, string> = {};
    if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
    return apiFetch("/api/backend/scans", {
      method: "POST",
      headers,
      body: JSON.stringify(input),
    });
  },

  cancel(scanId: string): Promise<ScanCancelResponse> {
    return apiFetch(`/api/backend/scans/${encodeURIComponent(scanId)}/cancel`, {
      method: "POST",
    });
  },

  listJobs(scanId: string): Promise<ScanJob[]> {
    return apiFetch(`/api/backend/scans/${encodeURIComponent(scanId)}/jobs`);
  },

  listFindings(
    scanId: string,
    params: { severity?: string; confidence?: string; lifecycle_status?: string } = {},
  ): Promise<Finding[]> {
    return apiFetch(
      `/api/backend/scans/${encodeURIComponent(scanId)}/findings${buildQuery(params)}`,
    );
  },
};
