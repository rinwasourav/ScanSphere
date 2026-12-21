"use client";

import * as React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, Pencil, Trash2 } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { projectsService } from "@/services/projects";
import { targetsService } from "@/services/targets";
import { scansService } from "@/services/scans";
import { findingsService } from "@/services/findings";
import { canAdmin, canWrite, formatDate } from "@/lib/utils";
import type { Finding, Project, Scan, Target } from "@/types/api";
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
import {
  ErrorState,
  LifecycleBadge,
  PageHeader,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/shared/badges";

const TEXTAREA_CLS =
  "min-h-[84px] w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-sm text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]";

export default function ProjectDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const { activeOrg } = useAuth();
  const projectId = params.id;

  const [project, setProject] = React.useState<Project | null>(null);
  const [targets, setTargets] = React.useState<Target[]>([]);
  const [scans, setScans] = React.useState<Scan[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [feedback, setFeedback] = React.useState<string | null>(null);

  const [editOpen, setEditOpen] = React.useState(false);
  const [editName, setEditName] = React.useState("");
  const [editDesc, setEditDesc] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  const writable = canWrite(activeOrg?.role);
  const isAdmin = canAdmin(activeOrg?.role);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [p, t, s, f] = await Promise.all([
        projectsService.get(projectId),
        targetsService.list(projectId, 100),
        scansService.list({ project_id: projectId, limit: 50 }),
        findingsService.list({ project_id: projectId, limit: 50 }),
      ]);
      setProject(p);
      setEditName(p.name);
      setEditDesc(p.description || "");
      setTargets(t);
      setScans(s);
      setFindings(f);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load project.");
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (editName.trim().length < 2) {
      setError("Project name must be at least 2 characters.");
      return;
    }
    setSaving(true);
    setFeedback(null);
    try {
      const updated = await projectsService.update(projectId, {
        name: editName.trim(),
        description: editDesc,
      });
      setProject(updated);
      setEditOpen(false);
      setFeedback("Project updated.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update project.");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!window.confirm("Delete this project and its associated records? This cannot be undone.")) {
      return;
    }
    setDeleting(true);
    try {
      await projectsService.remove(projectId);
      router.replace("/projects");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete project.");
      setDeleting(false);
    }
  };

  if (loading) {
    return <Skeleton className="h-72 w-full" />;
  }

  if (error && !project) {
    return <ErrorState message={error} onRetry={() => void load()} />;
  }

  if (!project) return null;

  return (
    <div>
      <Link
        href="/projects"
        className="mb-3 inline-flex items-center gap-1.5 text-sm text-[var(--text-subtle)] hover:text-[var(--text)]"
      >
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to projects
      </Link>

      <PageHeader
        title={project.name}
        description={project.description || "No project description provided."}
        actions={
          <div className="flex items-center gap-2">
            {writable ? (
              <Dialog open={editOpen} onOpenChange={setEditOpen}>
                <DialogTrigger asChild>
                  <Button variant="outline" size="sm">
                    <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                    Edit
                  </Button>
                </DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>Edit project</DialogTitle>
                    <DialogDescription>Update project metadata.</DialogDescription>
                  </DialogHeader>
                  <form onSubmit={(e) => void handleSave(e)} className="space-y-4">
                    <div className="space-y-1.5">
                      <Label htmlFor="edit_name">Name</Label>
                      <Input
                        id="edit_name"
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                        required
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="edit_desc">Description</Label>
                      <textarea
                        id="edit_desc"
                        className={TEXTAREA_CLS}
                        value={editDesc}
                        onChange={(e) => setEditDesc(e.target.value)}
                      />
                    </div>
                    <div className="flex justify-end gap-2">
                      <Button type="button" variant="outline" onClick={() => setEditOpen(false)}>
                        Cancel
                      </Button>
                      <Button type="submit" disabled={saving}>
                        {saving ? "Saving..." : "Save changes"}
                      </Button>
                    </div>
                  </form>
                </DialogContent>
              </Dialog>
            ) : null}
            {isAdmin ? (
              <Button variant="destructive" size="sm" onClick={() => void handleDelete()} disabled={deleting}>
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                {deleting ? "Deleting..." : "Delete"}
              </Button>
            ) : null}
          </div>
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

      <div className="mb-6 grid gap-4 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-[var(--text-subtle)]">
              Targets
            </p>
            <p className="mt-1 text-2xl font-semibold text-[var(--text)]">{targets.length}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-[var(--text-subtle)]">
              Scans
            </p>
            <p className="mt-1 text-2xl font-semibold text-[var(--text)]">{scans.length}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-[var(--text-subtle)]">
              Findings
            </p>
            <p className="mt-1 text-2xl font-semibold text-[var(--text)]">{findings.length}</p>
          </CardContent>
        </Card>
      </div>

      <div className="space-y-6">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle className="text-base">Targets</CardTitle>
              <CardDescription>Authorized hosts scoped to this project.</CardDescription>
            </div>
            <Button asChild variant="outline" size="sm">
              <Link href="/targets">Manage targets</Link>
            </Button>
          </CardHeader>
          <CardContent className="p-0">
            {targets.length === 0 ? (
              <div className="p-6 text-sm text-[var(--text-subtle)]">No targets registered yet.</div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Target</TableHead>
                    <TableHead>URL</TableHead>
                    <TableHead>Ownership</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {targets.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell className="font-medium">
                        <Link href={`/targets/${t.id}`} className="hover:text-[var(--primary)]">
                          {t.name}
                        </Link>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-[var(--text-subtle)]">
                        {t.base_url}
                      </TableCell>
                      <TableCell>
                        <Badge variant={t.verification_status === "verified" ? "success" : "warning"}>
                          {t.verification_status}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle className="text-base">Recent Scans</CardTitle>
              <CardDescription>Latest executions for this project.</CardDescription>
            </div>
            <Button asChild variant="outline" size="sm">
              <Link href="/scans">All scans</Link>
            </Button>
          </CardHeader>
          <CardContent className="p-0">
            {scans.length === 0 ? (
              <div className="p-6 text-sm text-[var(--text-subtle)]">No scans started yet.</div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Scan ID</TableHead>
                    <TableHead>Profile</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Created</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {scans.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell className="font-mono text-xs">
                        <Link href={`/scans/${s.id}`} className="text-[var(--primary)] hover:underline">
                          {s.id.slice(0, 8)}
                        </Link>
                      </TableCell>
                      <TableCell>{s.profile.replaceAll("_", " ")}</TableCell>
                      <TableCell>
                        <ScanStatusBadge status={s.status} />
                      </TableCell>
                      <TableCell className="text-xs text-[var(--text-subtle)]">
                        {formatDate(s.created_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle className="text-base">Findings</CardTitle>
              <CardDescription>Vulnerabilities observed in this project.</CardDescription>
            </div>
            <Button asChild variant="outline" size="sm">
              <Link href="/findings">All findings</Link>
            </Button>
          </CardHeader>
          <CardContent className="p-0">
            {findings.length === 0 ? (
              <div className="p-6 text-sm text-[var(--text-subtle)]">No findings recorded yet.</div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Title</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Lifecycle</TableHead>
                    <TableHead>Endpoint</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {findings.map((f) => (
                    <TableRow key={f.id}>
                      <TableCell className="font-medium">
                        <Link href={`/findings/${f.id}`} className="hover:text-[var(--primary)]">
                          {f.title}
                        </Link>
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={f.severity} />
                      </TableCell>
                      <TableCell>
                        <LifecycleBadge status={f.lifecycle_status} />
                      </TableCell>
                      <TableCell className="max-w-xs truncate font-mono text-xs text-[var(--text-subtle)]">
                        {f.endpoint}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
