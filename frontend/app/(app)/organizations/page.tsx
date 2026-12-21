"use client";

import * as React from "react";
import { Building2, Plus, ScrollText, Users } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { organizationsService } from "@/services/organizations";
import { addMemberSchema } from "@/lib/validators";
import { canAdmin, formatDate, roleLabel } from "@/lib/utils";
import type { AuditLog, Member, Organization, Role } from "@/types/api";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Alert, Skeleton } from "@/components/ui/alert";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState, ErrorState, PageHeader } from "@/components/shared/badges";

const SELECT_CLS =
  "h-9 w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-sm text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]";

export default function OrganizationsPage() {
  const { user, activeOrg, setActiveOrgId, refresh: refreshAuth } = useAuth();
  const [orgs, setOrgs] = React.useState<Organization[]>([]);
  const [members, setMembers] = React.useState<Member[]>([]);
  const [auditLogs, setAuditLogs] = React.useState<AuditLog[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [feedback, setFeedback] = React.useState<string | null>(null);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [orgName, setOrgName] = React.useState("");
  const [createError, setCreateError] = React.useState<string | null>(null);
  const [creating, setCreating] = React.useState(false);

  const [memberOpen, setMemberOpen] = React.useState(false);
  const [memberEmail, setMemberEmail] = React.useState("");
  const [memberRole, setMemberRole] = React.useState<"org_admin" | "security_analyst" | "viewer">(
    "security_analyst",
  );
  const [memberError, setMemberError] = React.useState<string | null>(null);
  const [addingMember, setAddingMember] = React.useState(false);

  const isAdmin = canAdmin(activeOrg?.role);
  const orgId = activeOrg?.organization_id;
  const emailVerified = Boolean(user?.email_verified);

  const load = React.useCallback(async () => {
    if (!emailVerified) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const orgList = await organizationsService.list();
      setOrgs(orgList);
      const selectedId = orgId ?? orgList[0]?.id;
      if (selectedId) {
        const [memberList, logs] = await Promise.all([
          organizationsService.listMembers(selectedId),
          isAdmin ? organizationsService.listAuditLogs(selectedId, 50, 0) : Promise.resolve([]),
        ]);
        setMembers(memberList);
        setAuditLogs(logs);
      } else {
        setMembers([]);
        setAuditLogs([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load organization details.");
    } finally {
      setLoading(false);
    }
  }, [orgId, isAdmin, emailVerified]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = orgName.trim();
    if (trimmed.length < 2) {
      setCreateError("Organization name must be at least 2 characters.");
      return;
    }
    setCreateError(null);
    setCreating(true);
    try {
      const created = await organizationsService.create(trimmed);
      setOrgName("");
      setCreateOpen(false);
      setFeedback(`Created organization "${created.name}".`);
      await refreshAuth();
      setActiveOrgId(created.id);
      await load();
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "Could not create organization.");
    } finally {
      setCreating(false);
    }
  };

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrg) return;
    const parsed = addMemberSchema.safeParse({ email: memberEmail, role: memberRole });
    if (!parsed.success) {
      setMemberError(parsed.error.issues[0]?.message ?? "Invalid member details.");
      return;
    }
    setMemberError(null);
    setAddingMember(true);
    try {
      await organizationsService.addMember(
        activeOrg.organization_id,
        parsed.data.email,
        parsed.data.role,
      );
      setMemberEmail("");
      setMemberRole("security_analyst");
      setMemberOpen(false);
      setFeedback(`Added ${parsed.data.email} to ${activeOrg.organization_name}.`);
      await load();
    } catch (err) {
      setMemberError(err instanceof Error ? err.message : "Could not add team member.");
    } finally {
      setAddingMember(false);
    }
  };

  const handleRoleChange = async (membershipId: string, role: Role) => {
    if (!activeOrg) return;
    setFeedback(null);
    setError(null);
    try {
      await organizationsService.updateMemberRole(activeOrg.organization_id, membershipId, role);
      setFeedback("Updated member role.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update role.");
    }
  };

  return (
    <div>
      <PageHeader
        title="Organizations & Team"
        description="Manage tenant workspaces, role-based access control, and security audit logs."
        actions={
          user?.email_verified ? (
            <Dialog open={createOpen} onOpenChange={setCreateOpen}>
              <DialogTrigger asChild>
                <Button size="sm">
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  New organization
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Create organization</DialogTitle>
                  <DialogDescription>
                    Organizations strictly isolate projects, targets, scans, and findings.
                  </DialogDescription>
                </DialogHeader>
                <form onSubmit={(e) => void handleCreateOrg(e)} className="space-y-4">
                  {createError ? <Alert variant="danger">{createError}</Alert> : null}
                  <div className="space-y-1.5">
                    <Label htmlFor="org_name">Organization name</Label>
                    <Input
                      id="org_name"
                      value={orgName}
                      onChange={(e) => setOrgName(e.target.value)}
                      placeholder="Acme Security Team"
                      required
                    />
                  </div>
                  <div className="flex justify-end gap-2">
                    <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                      Cancel
                    </Button>
                    <Button type="submit" disabled={creating}>
                      {creating ? "Creating..." : "Create"}
                    </Button>
                  </div>
                </form>
              </DialogContent>
            </Dialog>
          ) : null
        }
      />

      {feedback ? (
        <Alert variant="success" className="mb-4">
          {feedback}
        </Alert>
      ) : null}
      {error ? (
        <div className="mb-4">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : null}

      {!user?.email_verified ? (
        <Alert variant="warning">
          Verify your email address before viewing or managing organizations.
        </Alert>
      ) : loading ? (
        <div className="space-y-4">
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-56 w-full" />
        </div>
      ) : (
        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Building2 className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
                Your Organizations
              </CardTitle>
              <CardDescription>Select the active organization context for the dashboard.</CardDescription>
            </CardHeader>
            <CardContent>
              {orgs.length === 0 ? (
                <EmptyState
                  title="No organizations yet"
                  description="Create your first organization to isolate projects and authorized targets."
                />
              ) : (
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  {orgs.map((org) => {
                    const selected = activeOrg?.organization_id === org.id;
                    const membership = user.memberships.find((m) => m.organization_id === org.id);
                    return (
                      <button
                        key={org.id}
                        type="button"
                        onClick={() => setActiveOrgId(org.id)}
                        className={`rounded-lg border p-4 text-left transition-colors ${
                          selected
                            ? "border-[var(--primary)] bg-[var(--primary)]/5"
                            : "border-[var(--border)] bg-[var(--surface)] hover:bg-[var(--surface-muted)]/50"
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-semibold text-[var(--text)]">{org.name}</span>
                          {selected ? <Badge variant="primary">Active</Badge> : null}
                        </div>
                        <p className="mt-1 font-mono text-xs text-[var(--text-subtle)]">{org.slug}</p>
                        <div className="mt-3 flex items-center justify-between text-xs text-[var(--text-subtle)]">
                          <span>{membership ? roleLabel(membership.role) : "Member"}</span>
                          <span>Plan: {org.subscription_plan}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Users className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
                  Team Members
                </CardTitle>
                <CardDescription>
                  {activeOrg
                    ? `Members with access to ${activeOrg.organization_name}`
                    : "Select an organization to view members"}
                </CardDescription>
              </div>
              {isAdmin && activeOrg ? (
                <Dialog open={memberOpen} onOpenChange={setMemberOpen}>
                  <DialogTrigger asChild>
                    <Button size="sm" variant="outline">
                      <Plus className="h-4 w-4" aria-hidden="true" />
                      Add member
                    </Button>
                  </DialogTrigger>
                  <DialogContent>
                    <DialogHeader>
                      <DialogTitle>Add existing user</DialogTitle>
                      <DialogDescription>
                        Grant an existing ScanSphere account access to {activeOrg.organization_name}.
                      </DialogDescription>
                    </DialogHeader>
                    <form onSubmit={(e) => void handleAddMember(e)} className="space-y-4">
                      {memberError ? <Alert variant="danger">{memberError}</Alert> : null}
                      <div className="space-y-1.5">
                        <Label htmlFor="member_email">User email</Label>
                        <Input
                          id="member_email"
                          type="email"
                          value={memberEmail}
                          onChange={(e) => setMemberEmail(e.target.value)}
                          placeholder="analyst@example.com"
                          required
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="member_role">Role</Label>
                        <select
                          id="member_role"
                          className={SELECT_CLS}
                          value={memberRole}
                          onChange={(e) =>
                            setMemberRole(
                              e.target.value as "org_admin" | "security_analyst" | "viewer",
                            )
                          }
                        >
                          <option value="viewer">Viewer (read-only)</option>
                          <option value="security_analyst">Security Analyst (manage scans & findings)</option>
                          <option value="org_admin">Org Admin (manage team & audit logs)</option>
                        </select>
                      </div>
                      <div className="flex justify-end gap-2">
                        <Button type="button" variant="outline" onClick={() => setMemberOpen(false)}>
                          Cancel
                        </Button>
                        <Button type="submit" disabled={addingMember}>
                          {addingMember ? "Adding..." : "Add member"}
                        </Button>
                      </div>
                    </form>
                  </DialogContent>
                </Dialog>
              ) : null}
            </CardHeader>
            <CardContent className="p-0">
              {members.length === 0 ? (
                <div className="p-6 text-sm text-[var(--text-subtle)]">No members found.</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Email</TableHead>
                      <TableHead>Role</TableHead>
                      <TableHead>Joined</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {members.map((m) => (
                      <TableRow key={m.id}>
                        <TableCell className="font-medium">{m.full_name}</TableCell>
                        <TableCell>{m.email}</TableCell>
                        <TableCell>
                          {isAdmin && m.role !== "super_admin" ? (
                            <select
                              aria-label={`Role for ${m.email}`}
                              className="h-8 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 text-xs text-[var(--text)]"
                              value={m.role}
                              onChange={(e) => void handleRoleChange(m.id, e.target.value as Role)}
                            >
                              <option value="viewer">Viewer</option>
                              <option value="security_analyst">Security Analyst</option>
                              <option value="org_admin">Org Admin</option>
                            </select>
                          ) : (
                            <Badge variant={m.role === "org_admin" || m.role === "super_admin" ? "primary" : "default"}>
                              {roleLabel(m.role)}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell className="text-xs text-[var(--text-subtle)]">
                          {formatDate(m.created_at)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ScrollText className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
                Audit Logs
              </CardTitle>
              <CardDescription>
                Administrative and security events recorded by the backend (redacted of secrets).
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              {!isAdmin ? (
                <div className="p-6 text-sm text-[var(--text-subtle)]">
                  Audit logs are restricted to Organization Admins and Super Admins.
                </div>
              ) : auditLogs.length === 0 ? (
                <div className="p-6 text-sm text-[var(--text-subtle)]">No audit events recorded yet.</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Time</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>Resource</TableHead>
                      <TableHead>IP</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditLogs.map((log) => (
                      <TableRow key={log.id}>
                        <TableCell className="whitespace-nowrap text-xs text-[var(--text-subtle)]">
                          {formatDate(log.created_at)}
                        </TableCell>
                        <TableCell>
                          <Badge variant="default" className="font-mono text-[11px]">
                            {log.action}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          <span className="font-medium">{log.resource_type}</span>
                          {log.resource_id ? (
                            <span className="ml-1 font-mono text-[var(--text-subtle)]">
                              {log.resource_id.slice(0, 8)}
                            </span>
                          ) : null}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-[var(--text-subtle)]">
                          {log.ip_address || "—"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
