"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowRight, Globe, Plus } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { projectsService } from "@/services/projects";
import { targetsService } from "@/services/targets";
import { targetSchema } from "@/lib/validators";
import { canWrite, formatShortDate } from "@/lib/utils";
import type { Project, ScanReadiness, Target } from "@/types/api";
import { Card, CardContent } from "@/components/ui/card";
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

export default function TargetsPage() {
  const { user, activeOrg } = useAuth();
  const [projects, setProjects] = React.useState<Project[]>([]);
  const [targets, setTargets] = React.useState<Target[]>([]);
  const [readiness, setReadiness] = React.useState<Record<string, ScanReadiness>>({});
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [feedback, setFeedback] = React.useState<string | null>(null);

  const [open, setOpen] = React.useState(false);
  const [projectId, setProjectId] = React.useState("");
  const [name, setName] = React.useState("");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [pathPrefix, setPathPrefix] = React.useState("/");
  const [allowSubdomains, setAllowSubdomains] = React.useState(false);
  const [verificationMethod, setVerificationMethod] = React.useState<"dns_txt" | "http_file">(
    "dns_txt",
  );
  const [formError, setFormError] = React.useState<string | null>(null);
  const [submitting, setSubmitting] = React.useState(false);

  const orgId = activeOrg?.organization_id;
  const emailVerified = Boolean(user?.email_verified);
  const writable = canWrite(activeOrg?.role) && emailVerified;

  const load = React.useCallback(async () => {
    if (!emailVerified) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [p, t] = await Promise.all([
        projectsService.list(orgId, 100),
        targetsService.list(undefined, 100),
      ]);
      const filteredProjects = orgId ? p.filter((x) => x.organization_id === orgId) : p;
      const filteredTargets = orgId ? t.filter((x) => x.organization_id === orgId) : t;
      setProjects(filteredProjects);
      setTargets(filteredTargets);
      if (!projectId && filteredProjects[0]) setProjectId(filteredProjects[0].id);

      const readinessEntries = await Promise.all(
        filteredTargets.map(async (target) => {
          try {
            const r = await targetsService.getScanReadiness(target.id);
            return [target.id, r] as const;
          } catch {
            return null;
          }
        }),
      );
      const map: Record<string, ScanReadiness> = {};
      for (const entry of readinessEntries) {
        if (entry) map[entry[0]] = entry[1];
      }
      setReadiness(map);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load targets.");
    } finally {
      setLoading(false);
    }
  }, [orgId, projectId, emailVerified]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = targetSchema.safeParse({
      project_id: projectId,
      name,
      base_url: baseUrl,
      path_prefix: pathPrefix || "/",
      allow_subdomains: allowSubdomains,
      verification_method: verificationMethod,
    });
    if (!parsed.success) {
      setFormError(parsed.error.issues[0]?.message ?? "Invalid target input.");
      return;
    }
    setFormError(null);
    setSubmitting(true);
    try {
      const created = await targetsService.create(parsed.data);
      setName("");
      setBaseUrl("");
      setPathPrefix("/");
      setAllowSubdomains(false);
      setOpen(false);
      setFeedback(`Added target "${created.name}". Complete ownership verification and written authorization before scanning.`);
      await load();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to add target.");
    } finally {
      setSubmitting(false);
    }
  };

  const projectById = new Map(projects.map((p) => [p.id, p]));

  return (
    <div>
      <PageHeader
        title="Targets"
        description="Domain ownership verification and written testing authorization are tracked separately."
        actions={
          writable ? (
            <Dialog open={open} onOpenChange={setOpen}>
              <DialogTrigger asChild>
                <Button size="sm" disabled={projects.length === 0}>
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  Add target
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Register authorized target</DialogTitle>
                  <DialogDescription>
                    Adding a target does not permit scanning. Ownership proof and written
                    authorization are both enforced by the backend before scans start.
                  </DialogDescription>
                </DialogHeader>
                <form onSubmit={(e) => void handleCreate(e)} className="space-y-4">
                  {formError ? <Alert variant="danger">{formError}</Alert> : null}
                  <div className="space-y-1.5">
                    <Label htmlFor="target_project">Project</Label>
                    <select
                      id="target_project"
                      className={SELECT_CLS}
                      value={projectId}
                      onChange={(e) => setProjectId(e.target.value)}
                      required
                    >
                      {projects.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="target_name">Target name</Label>
                    <Input
                      id="target_name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Production Web App"
                      required
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="target_url">Base URL</Label>
                    <Input
                      id="target_url"
                      type="url"
                      value={baseUrl}
                      onChange={(e) => setBaseUrl(e.target.value)}
                      placeholder="https://app.example.com"
                      required
                    />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="space-y-1.5">
                      <Label htmlFor="target_prefix">Path prefix</Label>
                      <Input
                        id="target_prefix"
                        value={pathPrefix}
                        onChange={(e) => setPathPrefix(e.target.value)}
                        placeholder="/"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="target_method">Ownership method</Label>
                      <select
                        id="target_method"
                        className={SELECT_CLS}
                        value={verificationMethod}
                        onChange={(e) =>
                          setVerificationMethod(e.target.value as "dns_txt" | "http_file")
                        }
                      >
                        <option value="dns_txt">DNS TXT record</option>
                        <option value="http_file">HTTP verification file</option>
                      </select>
                    </div>
                  </div>
                  <label className="flex items-center gap-2 text-sm text-[var(--text)]">
                    <input
                      type="checkbox"
                      checked={allowSubdomains}
                      onChange={(e) => setAllowSubdomains(e.target.checked)}
                      className="h-4 w-4 rounded border-[var(--border)]"
                    />
                    Allow subdomains of this host within scope
                  </label>
                  <div className="flex justify-end gap-2">
                    <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                      Cancel
                    </Button>
                    <Button type="submit" disabled={submitting}>
                      {submitting ? "Adding..." : "Add target"}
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
        <Alert variant="warning">Verify your email address before managing targets.</Alert>
      ) : loading ? (
        <Skeleton className="h-64 w-full" />
      ) : targets.length === 0 ? (
        <EmptyState
          title="No targets registered"
          description={
            projects.length === 0
              ? "Create a project first, then add an authorized target."
              : "Register your first web application target to begin ownership verification."
          }
          action={
            projects.length === 0 ? (
              <Button asChild size="sm">
                <Link href="/projects">Go to projects</Link>
              </Button>
            ) : writable ? (
              <Button size="sm" onClick={() => setOpen(true)}>
                <Plus className="h-4 w-4" aria-hidden="true" />
                Add target
              </Button>
            ) : undefined
          }
        />
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Target</TableHead>
                  <TableHead>Project</TableHead>
                  <TableHead>Ownership</TableHead>
                  <TableHead>Authorization</TableHead>
                  <TableHead>Added</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {targets.map((target) => {
                  const r = readiness[target.id];
                  const project = projectById.get(target.project_id);
                  return (
                    <TableRow key={target.id}>
                      <TableCell>
                        <Link
                          href={`/targets/${target.id}`}
                          className="flex items-center gap-2 font-medium text-[var(--text)] hover:text-[var(--primary)]"
                        >
                          <Globe className="h-4 w-4 shrink-0 text-[var(--primary)]" aria-hidden="true" />
                          <span>{target.name}</span>
                        </Link>
                        <div className="mt-0.5 font-mono text-xs text-[var(--text-subtle)]">
                          {target.base_url}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-[var(--text-subtle)]">
                        {project?.name ?? target.project_id.slice(0, 8)}
                      </TableCell>
                      <TableCell>
                        <Badge variant={target.verification_status === "verified" ? "success" : "warning"}>
                          {target.verification_status}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {r ? (
                          <Badge variant={r.has_active_authorization ? "success" : "danger"}>
                            {r.has_active_authorization ? "Authorized" : "Missing / expired"}
                          </Badge>
                        ) : (
                          <Badge variant="default">Unknown</Badge>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-[var(--text-subtle)]">
                        {formatShortDate(target.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button asChild variant="ghost" size="sm">
                          <Link href={`/targets/${target.id}`}>
                            Manage
                            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </Link>
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
