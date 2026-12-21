"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowRight, FolderKanban, Plus } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { projectsService } from "@/services/projects";
import { projectSchema } from "@/lib/validators";
import { canWrite, formatShortDate } from "@/lib/utils";
import type { Project } from "@/types/api";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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

const TEXTAREA_CLS =
  "min-h-[84px] w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-sm text-[var(--text)] placeholder:text-[var(--text-subtle)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]";

export default function ProjectsPage() {
  const { user, activeOrg } = useAuth();
  const [projects, setProjects] = React.useState<Project[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [feedback, setFeedback] = React.useState<string | null>(null);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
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
      const list = await projectsService.list(orgId, 100);
      setProjects(orgId ? list.filter((p) => p.organization_id === orgId) : list);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load projects.");
    } finally {
      setLoading(false);
    }
  }, [orgId, emailVerified]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = projectSchema.safeParse({
      organization_id: activeOrg?.organization_id ?? "",
      name,
      description,
    });
    if (!parsed.success) {
      setFormError(parsed.error.issues[0]?.message ?? "Invalid project input.");
      return;
    }
    setFormError(null);
    setSubmitting(true);
    try {
      const created = await projectsService.create(parsed.data);
      setName("");
      setDescription("");
      setCreateOpen(false);
      setFeedback(`Created project "${created.name}".`);
      await load();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to create project.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Projects"
        description={
          activeOrg
            ? `Applications and assessment scopes inside ${activeOrg.organization_name}`
            : "Group authorized targets, scans, and findings into projects."
        }
        actions={
          writable ? (
            <Dialog open={createOpen} onOpenChange={setCreateOpen}>
              <DialogTrigger asChild>
                <Button size="sm">
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  New project
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Create project</DialogTitle>
                  <DialogDescription>
                    Group related web applications and APIs under one assessment project.
                  </DialogDescription>
                </DialogHeader>
                <form onSubmit={(e) => void handleCreate(e)} className="space-y-4">
                  {formError ? <Alert variant="danger">{formError}</Alert> : null}
                  <div className="space-y-1.5">
                    <Label htmlFor="project_name">Project name</Label>
                    <Input
                      id="project_name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Customer Portal"
                      required
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="project_desc">Description</Label>
                    <textarea
                      id="project_desc"
                      className={TEXTAREA_CLS}
                      value={description}
                      onChange={(e) => setDescription(e.target.value)}
                      placeholder="Scope notes and business owner details"
                    />
                  </div>
                  <div className="flex justify-end gap-2">
                    <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                      Cancel
                    </Button>
                    <Button type="submit" disabled={submitting}>
                      {submitting ? "Creating..." : "Create project"}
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
        <Alert variant="warning">Verify your email address before managing projects.</Alert>
      ) : loading ? (
        <Skeleton className="h-64 w-full" />
      ) : projects.length === 0 ? (
        <EmptyState
          title="No projects yet"
          description="Create a project to start adding authorized targets and running security scans."
          action={
            writable ? (
              <Button size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="h-4 w-4" aria-hidden="true" />
                Create your first project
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
                  <TableHead>Project</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {projects.map((project) => (
                  <TableRow key={project.id}>
                    <TableCell className="font-medium">
                      <Link
                        href={`/projects/${project.id}`}
                        className="inline-flex items-center gap-2 text-[var(--text)] hover:text-[var(--primary)]"
                      >
                        <FolderKanban className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
                        {project.name}
                      </Link>
                    </TableCell>
                    <TableCell className="max-w-md truncate text-[var(--text-subtle)]">
                      {project.description || "—"}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-[var(--text-subtle)]">
                      {formatShortDate(project.created_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button asChild variant="ghost" size="sm">
                        <Link href={`/projects/${project.id}`}>
                          Open
                          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                        </Link>
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
