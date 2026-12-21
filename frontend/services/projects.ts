import { apiFetch, buildQuery } from "@/lib/api-client";
import type { Project } from "@/types/api";

export interface ProjectCreateInput {
  organization_id: string;
  name: string;
  description?: string;
}

export interface ProjectUpdateInput {
  name?: string;
  description?: string;
}

export const projectsService = {
  list(organizationId?: string, limit = 50, offset = 0): Promise<Project[]> {
    return apiFetch(
      `/api/backend/projects${buildQuery({ organization_id: organizationId, limit, offset })}`,
    );
  },

  get(projectId: string): Promise<Project> {
    return apiFetch(`/api/backend/projects/${encodeURIComponent(projectId)}`);
  },

  create(input: ProjectCreateInput): Promise<Project> {
    return apiFetch("/api/backend/projects", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  update(projectId: string, input: ProjectUpdateInput): Promise<Project> {
    return apiFetch(`/api/backend/projects/${encodeURIComponent(projectId)}`, {
      method: "PATCH",
      body: JSON.stringify(input),
    });
  },

  remove(projectId: string): Promise<void> {
    return apiFetch(`/api/backend/projects/${encodeURIComponent(projectId)}`, {
      method: "DELETE",
    });
  },
};
