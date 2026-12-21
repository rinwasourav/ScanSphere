import { apiFetch, buildQuery } from "@/lib/api-client";
import type { AuditLog, Member, Organization, Role } from "@/types/api";

export const organizationsService = {
  list(): Promise<Organization[]> {
    return apiFetch("/api/backend/organizations");
  },

  create(name: string): Promise<Organization> {
    return apiFetch("/api/backend/organizations", {
      method: "POST",
      body: JSON.stringify({ name }),
    });
  },

  listMembers(organizationId: string): Promise<Member[]> {
    return apiFetch(`/api/backend/organizations/${encodeURIComponent(organizationId)}/members`);
  },

  addMember(organizationId: string, email: string, role: Role): Promise<Member> {
    return apiFetch(`/api/backend/organizations/${encodeURIComponent(organizationId)}/members`, {
      method: "POST",
      body: JSON.stringify({ email, role }),
    });
  },

  updateMemberRole(organizationId: string, membershipId: string, role: Role): Promise<Member> {
    return apiFetch(
      `/api/backend/organizations/${encodeURIComponent(organizationId)}/members/${encodeURIComponent(membershipId)}`,
      {
        method: "PATCH",
        body: JSON.stringify({ role }),
      },
    );
  },

  listAuditLogs(organizationId: string, limit = 50, offset = 0): Promise<AuditLog[]> {
    return apiFetch(
      `/api/backend/organizations/${encodeURIComponent(organizationId)}/audit-logs${buildQuery({ limit, offset })}`,
    );
  },
};
