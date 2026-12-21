import { apiFetch, buildQuery } from "@/lib/api-client";
import type {
  AuthorizationRecord,
  ScanReadiness,
  Target,
  TargetVerificationResult,
  VerificationChallenge,
} from "@/types/api";

export interface TargetCreateInput {
  project_id: string;
  name: string;
  base_url: string;
  allow_subdomains?: boolean;
  path_prefix?: string;
  verification_method?: "dns_txt" | "http_file";
}

export interface AuthorizationCreateInput {
  approver_name: string;
  scope_notes?: string;
  rules_of_engagement?: string;
  reference_document?: string;
  attested_permission: boolean;
  expires_at: string;
}

export const targetsService = {
  list(projectId?: string, limit = 100, offset = 0): Promise<Target[]> {
    return apiFetch(
      `/api/backend/targets${buildQuery({ project_id: projectId, limit, offset })}`,
    );
  },

  get(targetId: string): Promise<Target> {
    return apiFetch(`/api/backend/targets/${encodeURIComponent(targetId)}`);
  },

  create(input: TargetCreateInput): Promise<Target> {
    return apiFetch("/api/backend/targets", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  getChallenge(targetId: string): Promise<VerificationChallenge> {
    return apiFetch(`/api/backend/targets/${encodeURIComponent(targetId)}/challenge`);
  },

  verify(targetId: string): Promise<TargetVerificationResult> {
    return apiFetch(`/api/backend/targets/${encodeURIComponent(targetId)}/verify`, {
      method: "POST",
    });
  },

  getScanReadiness(targetId: string): Promise<ScanReadiness> {
    return apiFetch(`/api/backend/targets/${encodeURIComponent(targetId)}/scan-readiness`);
  },

  listAuthorizations(targetId: string): Promise<AuthorizationRecord[]> {
    return apiFetch(`/api/backend/targets/${encodeURIComponent(targetId)}/authorizations`);
  },

  recordAuthorization(
    targetId: string,
    input: AuthorizationCreateInput,
  ): Promise<AuthorizationRecord> {
    return apiFetch(`/api/backend/targets/${encodeURIComponent(targetId)}/authorizations`, {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  remove(targetId: string): Promise<void> {
    return apiFetch(`/api/backend/targets/${encodeURIComponent(targetId)}`, {
      method: "DELETE",
    });
  },
};
