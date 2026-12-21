"use client";

import * as React from "react";
import Link from "next/link";
import { Activity, FolderKanban, Globe, Plus, ShieldCheck } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { projectsService } from "@/services/projects";
import { targetsService } from "@/services/targets";
import { scansService } from "@/services/scans";
import { findingsService } from "@/services/findings";
import { canWrite, formatDate } from "@/lib/utils";
import type { Finding, Project, Scan, Target } from "@/types/api";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/alert";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  EmptyState,
  ErrorState,
  LifecycleBadge,
  PageHeader,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/shared/badges";
import { ScanStatusChart, SeverityBarChart } from "@/features/dashboard/charts";

const ACTIVE_STATUSES = new Set(["created", "queued", "running", "verifying", "cancelling"]);

export default function DashboardPage() {
  const { activeOrg, user } = useAuth();
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [projects, setProjects] = React.useState<Project[]>([]);
  const [targets, setTargets] = React.useState<Target[]>([]);
  const [scans, setScans] = React.useState<Scan[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);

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
      const [p, t, s, f] = await Promise.all([
        projectsService.list(orgId, 200),
        targetsService.list(undefined, 200),
        scansService.list({ limit: 200 }),
        findingsService.list({ limit: 200 }),
      ]);
      setProjects(orgId ? p.filter((x) => x.organization_id === orgId) : p);
      setTargets(orgId ? t.filter((x) => x.organization_id === orgId) : t);
      setScans(orgId ? s.filter((x) => x.organization_id === orgId) : s);
      setFindings(orgId ? f.filter((x) => x.organization_id === orgId) : f);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load security overview.");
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

  const verifiedTargets = targets.filter((t) => t.verification_status === "verified").length;
  const runningScans = scans.filter((s) => ACTIVE_STATUSES.has(s.status)).length;

  const severityCounts = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((sev) => ({
    severity: sev,
    count: findings.filter((f) => f.severity === sev && f.lifecycle_status !== "fixed").length,
  }));

  const statusBuckets = [
    "completed",
    "running",
    "queued",
    "verifying",
    "cancelling",
    "failed",
    "cancelled",
  ].map((status) => ({
    status,
    count: scans.filter((s) => s.status === status).length,
  }));

  const targetById = new Map(targets.map((t) => [t.id, t]));

  return (
    <div>
      <PageHeader
        title="Security Overview"
        description={
          activeOrg
            ? `Live metrics for ${activeOrg.organization_name}`
            : "Live metrics across your authorized projects"
        }
        actions={
          canWrite(activeOrg?.role) && user?.email_verified ? (
            <Button asChild size="sm">
              <Link href="/scans">
                <Plus className="h-4 w-4" aria-hidden="true" />
                New scan
              </Link>
            </Button>
          ) : null
        }
      />

      {error ? <ErrorState message={error} onRetry={() => void load()} /> : null}

      {loading ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Card key={i}>
              <CardContent className="p-5">
                <Skeleton className="mb-3 h-4 w-24" />
                <Skeleton className="h-8 w-16" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card>
              <CardContent className="flex items-center justify-between p-5">
                <div>
                  <p className="text-xs font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                    Total projects
                  </p>
                  <p className="mt-1 text-3xl font-semibold text-[var(--text)]">{projects.length}</p>
                </div>
                <FolderKanban className="h-6 w-6 text-[var(--primary)]" aria-hidden="true" />
              </CardContent>
            </Card>

            <Card>
              <CardContent className="flex items-center justify-between p-5">
                <div>
                  <p className="text-xs font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                    Verified targets
                  </p>
                  <p className="mt-1 text-3xl font-semibold text-[var(--text)]">
                    {verifiedTargets}
                  </p>
                  <p className="text-xs text-[var(--text-subtle)]">of {targets.length} registered</p>
                </div>
                <ShieldCheck className="h-6 w-6 text-[var(--success)]" aria-hidden="true" />
              </CardContent>
            </Card>

            <Card>
              <CardContent className="flex items-center justify-between p-5">
                <div>
                  <p className="text-xs font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                    Total scans
                  </p>
                  <p className="mt-1 text-3xl font-semibold text-[var(--text)]">{scans.length}</p>
                </div>
                <Activity className="h-6 w-6 text-[var(--info)]" aria-hidden="true" />
              </CardContent>
            </Card>

            <Card>
              <CardContent className="flex items-center justify-between p-5">
                <div>
                  <p className="text-xs font-medium uppercase tracking-wider text-[var(--text-subtle)]">
                    Running scans
                  </p>
                  <p className="mt-1 text-3xl font-semibold text-[var(--text)]">{runningScans}</p>
                </div>
                <Globe className="h-6 w-6 text-[var(--warning)]" aria-hidden="true" />
              </CardContent>
            </Card>
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Open vulnerabilities by severity</CardTitle>
                <CardDescription>Excludes findings marked fixed.</CardDescription>
              </CardHeader>
              <CardContent>
                <SeverityBarChart data={severityCounts} />
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Scan status overview</CardTitle>
                <CardDescription>Distribution across queued, active, and completed jobs.</CardDescription>
              </CardHeader>
              <CardContent>
                <ScanStatusChart data={statusBuckets} />
                <div className="mt-2 flex flex-wrap gap-3 text-xs text-[var(--text-subtle)]">
                  {statusBuckets
                    .filter((b) => b.count > 0)
                    .map((b) => (
                      <span key={b.status} className="capitalize">
                        {b.status}: <strong className="text-[var(--text)]">{b.count}</strong>
                      </span>
                    ))}
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-2">
            <Card>
              <CardHeader className="flex flex-row items-center justify-between">
                <div>
                  <CardTitle>Recent scan activity</CardTitle>
                  <CardDescription>Latest authorized assessments.</CardDescription>
                </div>
                <Link href="/scans" className="text-xs font-medium text-[var(--primary)] hover:underline">
                  View all
                </Link>
              </CardHeader>
              <CardContent className="p-0">
                {scans.length === 0 ? (
                  <div className="p-5">
                    <EmptyState
                      title="No scans yet"
                      description="Register and verify a target with active written authorization to launch your first scan."
                    />
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Target</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Progress</TableHead>
                        <TableHead>Created</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {scans.slice(0, 5).map((scan) => (
                        <TableRow key={scan.id}>
                          <TableCell className="font-medium">
                            <Link href={`/scans/${scan.id}`} className="text-[var(--primary)] hover:underline">
                              {targetById.get(scan.target_id)?.name || scan.target_id.slice(0, 8)}
                            </Link>
                          </TableCell>
                          <TableCell>
                            <ScanStatusBadge status={scan.status} />
                          </TableCell>
                          <TableCell>{scan.progress_pct}%</TableCell>
                          <TableCell className="text-xs text-[var(--text-subtle)]">
                            {formatDate(scan.created_at)}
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
                  <CardTitle>Recent findings</CardTitle>
                  <CardDescription>Latest deduplicated findings.</CardDescription>
                </div>
                <Link href="/findings" className="text-xs font-medium text-[var(--primary)] hover:underline">
                  View all
                </Link>
              </CardHeader>
              <CardContent className="p-0">
                {findings.length === 0 ? (
                  <div className="p-5">
                    <EmptyState
                      title="No findings recorded"
                      description="Findings and sanitized evidence appear here once scans complete."
                    />
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Title</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Lifecycle</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {findings.slice(0, 5).map((finding) => (
                        <TableRow key={finding.id}>
                          <TableCell className="max-w-[220px] truncate font-medium">
                            <Link href={`/findings/${finding.id}`} className="text-[var(--primary)] hover:underline">
                              {finding.title}
                            </Link>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={finding.severity} />
                          </TableCell>
                          <TableCell>
                            <LifecycleBadge status={finding.lifecycle_status} />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
