"use client";

import * as React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, RefreshCw, StopCircle } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { scansService } from "@/services/scans";
import { canWrite, formatDate } from "@/lib/utils";
import type { Finding, Scan, ScanJob } from "@/types/api";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Alert, Skeleton } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  ConfidenceBadge,
  ErrorState,
  LifecycleBadge,
  PageHeader,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/shared/badges";

const ACTIVE_STATUSES = new Set(["created", "queued", "running", "verifying", "cancelling"]);

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const scanId = params.id;
  const { activeOrg } = useAuth();

  const [scan, setScan] = React.useState<Scan | null>(null);
  const [jobs, setJobs] = React.useState<ScanJob[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [cancelNotice, setCancelNotice] = React.useState<{
    variant: "info" | "success" | "warning" | "danger";
    text: string;
  } | null>(null);
  const [cancelling, setCancelling] = React.useState(false);

  const writable = canWrite(activeOrg?.role);

  const load = React.useCallback(async () => {
    setError(null);
    try {
      const [s, j, f] = await Promise.all([
        scansService.get(scanId),
        scansService.listJobs(scanId),
        scansService.listFindings(scanId),
      ]);
      setScan(s);
      setJobs(j);
      setFindings(f);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan details.");
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const isActive = scan ? ACTIVE_STATUSES.has(scan.status) : false;

  React.useEffect(() => {
    if (!isActive) return;
    const timer = window.setInterval(() => {
      void load();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [isActive, load]);

  const handleCancel = async () => {
    if (!scan) return;
    if (!window.confirm("Request cancellation of this scan?")) return;
    setCancelling(true);
    setCancelNotice(null);
    try {
      const resp = await scansService.cancel(scan.id);
      setCancelNotice({
        variant: resp.status === "cancelled" ? "success" : "warning",
        text:
          resp.status === "cancelled"
            ? resp.message || "Scan cancelled."
            : resp.message ||
              "Cancellation requested. The worker is stopping gracefully; the scan is marked cancelling until confirmed stopped.",
      });
      await load();
    } catch (err) {
      setCancelNotice({
        variant: "danger",
        text: err instanceof Error ? err.message : "Failed to cancel scan.",
      });
    } finally {
      setCancelling(false);
    }
  };

  if (loading) return <Skeleton className="h-96 w-full" />;
  if (error && !scan) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!scan) return null;

  return (
    <div>
      <Link
        href="/scans"
        className="mb-3 inline-flex items-center gap-1.5 text-sm text-[var(--text-subtle)] hover:text-[var(--text)]"
      >
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to scans
      </Link>

      <PageHeader
        title={`Scan ${scan.id.slice(0, 8)}`}
        description={`Profile: ${scan.profile.replaceAll("_", " ")} · Target ID: ${scan.target_id.slice(0, 8)}`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ScanStatusBadge status={scan.status} />
            <Button variant="outline" size="sm" onClick={() => void load()}>
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Refresh
            </Button>
            {writable && isActive && scan.status !== "cancelling" ? (
              <Button
                variant="destructive"
                size="sm"
                onClick={() => void handleCancel()}
                disabled={cancelling}
              >
                <StopCircle className="h-3.5 w-3.5" aria-hidden="true" />
                {cancelling ? "Cancelling..." : "Cancel scan"}
              </Button>
            ) : null}
          </div>
        }
      />

      {cancelNotice ? (
        <Alert variant={cancelNotice.variant} className="mb-4">
          {cancelNotice.text}
        </Alert>
      ) : null}

      {scan.error_message ? (
        <Alert variant="danger" className="mb-4">
          <strong>Execution error:</strong> {scan.error_message}
        </Alert>
      ) : null}

      {scan.status === "cancelling" ? (
        <Alert variant="warning" className="mb-4">
          Cancellation has been requested and sent to the worker. This scan remains in{" "}
          <strong>cancelling</strong> state until the worker confirms termination.
        </Alert>
      ) : null}

      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-[var(--text-subtle)]">
              Progress
            </p>
            <p className="mt-1 text-2xl font-semibold text-[var(--text)]">{scan.progress_pct}%</p>
            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[var(--surface-muted)]">
              <div
                className="h-full bg-[var(--primary)] transition-all"
                style={{ width: `${Math.min(100, Math.max(0, scan.progress_pct))}%` }}
              />
            </div>
            <p className="mt-1.5 text-xs text-[var(--text-subtle)]">
              Stage: {scan.current_stage || "idle"}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-[var(--text-subtle)]">
              Pages Crawled
            </p>
            <p className="mt-1 text-2xl font-semibold text-[var(--text)]">{scan.pages_crawled}</p>
            <p className="mt-1.5 text-xs text-[var(--text-subtle)]">
              {scan.endpoints_discovered} endpoints discovered
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-[var(--text-subtle)]">
              Requests Sent
            </p>
            <p className="mt-1 text-2xl font-semibold text-[var(--text)]">{scan.requests_sent}</p>
            <p className="mt-1.5 text-xs text-[var(--text-subtle)]">
              Limit: {scan.config.max_requests ?? "default"}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-[var(--text-subtle)]">
              Findings
            </p>
            <p className="mt-1 text-2xl font-semibold text-[var(--text)]">{findings.length}</p>
            <p className="mt-1.5 text-xs text-[var(--text-subtle)]">
              {scan.completed_at ? `Finished ${formatDate(scan.completed_at)}` : isActive ? "Auto-refreshing every 5s" : "Not completed"}
            </p>
          </CardContent>
        </Card>
      </div>

      <div className="space-y-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Execution Jobs</CardTitle>
            <CardDescription>
              Worker job attempts, retries, and heartbeats recorded in PostgreSQL.
            </CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            {jobs.length === 0 ? (
              <div className="p-6 text-sm text-[var(--text-subtle)]">No worker jobs recorded yet.</div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Attempt</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Worker</TableHead>
                    <TableHead>Heartbeat</TableHead>
                    <TableHead>Error</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {jobs.map((job) => (
                    <TableRow key={job.id}>
                      <TableCell className="font-mono text-xs">
                        {job.attempt} / {job.max_retries}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant={
                            job.status === "completed"
                              ? "success"
                              : job.status === "failed"
                                ? "danger"
                                : "primary"
                          }
                        >
                          {job.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-[var(--text-subtle)]">
                        {job.worker_id || "—"}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-[var(--text-subtle)]">
                        {formatDate(job.heartbeat_at)}
                      </TableCell>
                      <TableCell className="max-w-xs truncate text-xs text-[var(--danger)]">
                        {job.error_message || "—"}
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
            <CardTitle className="text-base">Scan Findings</CardTitle>
            <CardDescription>Vulnerabilities observed during this scan execution.</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            {findings.length === 0 ? (
              <div className="p-6 text-sm text-[var(--text-subtle)]">
                No vulnerabilities recorded for this scan.
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Finding</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Confidence</TableHead>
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
                        <ConfidenceBadge confidence={f.confidence} />
                      </TableCell>
                      <TableCell>
                        <LifecycleBadge status={f.lifecycle_status} />
                      </TableCell>
                      <TableCell className="max-w-xs truncate font-mono text-xs text-[var(--text-subtle)]">
                        {f.http_method} {f.endpoint}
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
