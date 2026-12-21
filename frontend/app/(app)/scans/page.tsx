"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowRight, Play, Plus } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { scansService } from "@/services/scans";
import { targetsService } from "@/services/targets";
import { createScanSchema } from "@/lib/validators";
import { canWrite, formatDate } from "@/lib/utils";
import type { Scan, ScanProfile, ScanReadiness, Target } from "@/types/api";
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
import { EmptyState, ErrorState, PageHeader, ScanStatusBadge } from "@/components/shared/badges";

const SELECT_CLS =
  "h-9 w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-sm text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]";

function ScansContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const initialTarget = searchParams.get("target") ?? "";
  const { user, activeOrg } = useAuth();

  const [scans, setScans] = React.useState<Scan[]>([]);
  const [targets, setTargets] = React.useState<Target[]>([]);
  const [readiness, setReadiness] = React.useState<Record<string, ScanReadiness>>({});
  const [statusFilter, setStatusFilter] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const [open, setOpen] = React.useState(Boolean(initialTarget));
  const [targetId, setTargetId] = React.useState(initialTarget);
  const [profile, setProfile] = React.useState<ScanProfile>("low_impact");
  const [maxPages, setMaxPages] = React.useState("15");
  const [maxRequests, setMaxRequests] = React.useState("300");
  const [maxDuration, setMaxDuration] = React.useState("600");
  const [delay, setDelay] = React.useState("0.2");
  const [threads, setThreads] = React.useState("3");
  const [renderJs, setRenderJs] = React.useState(false);
  const [idempotencyKey, setIdempotencyKey] = React.useState("");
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
      const [scanList, targetList] = await Promise.all([
        scansService.list({ status: statusFilter || undefined, limit: 100 }),
        targetsService.list(undefined, 100),
      ]);
      const orgScans = orgId ? scanList.filter((s) => s.organization_id === orgId) : scanList;
      const orgTargets = orgId ? targetList.filter((t) => t.organization_id === orgId) : targetList;
      setScans(orgScans);
      setTargets(orgTargets);

      const readinessEntries = await Promise.all(
        orgTargets.map(async (t) => {
          try {
            const r = await targetsService.getScanReadiness(t.id);
            return [t.id, r] as const;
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
      if (!targetId && orgTargets.length > 0) {
        const eligible = orgTargets.find((t) => map[t.id]?.eligible);
        setTargetId((eligible ?? orgTargets[0]).id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scans.");
    } finally {
      setLoading(false);
    }
  }, [orgId, statusFilter, targetId, emailVerified]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const selectedReadiness = targetId ? readiness[targetId] : undefined;
  const targetById = new Map(targets.map((t) => [t.id, t]));

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = createScanSchema.safeParse({
      target_id: targetId,
      profile,
      max_pages: maxPages,
      max_requests: maxRequests,
      max_duration: maxDuration,
      delay,
      threads,
      render_js: renderJs,
    });
    if (!parsed.success) {
      setFormError(parsed.error.issues[0]?.message ?? "Invalid scan configuration.");
      return;
    }
    setFormError(null);
    setSubmitting(true);
    try {
      const created = await scansService.create(
        {
          target_id: parsed.data.target_id,
          profile: parsed.data.profile,
          config: {
            max_pages: parsed.data.max_pages,
            max_requests: parsed.data.max_requests,
            max_duration: parsed.data.max_duration,
            delay: parsed.data.delay,
            threads: parsed.data.threads,
            render_js: parsed.data.render_js,
          },
          idempotency_key: idempotencyKey.trim() || undefined,
        },
        idempotencyKey.trim() || undefined,
      );
      setOpen(false);
      router.push(`/scans/${created.id}`);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to create scan.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Scans"
        description="Launch authorized background assessments and monitor execution history."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter scans by status"
              className="h-8 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2.5 text-xs text-[var(--text)]"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="queued">Queued</option>
              <option value="running">Running</option>
              <option value="verifying">Verifying</option>
              <option value="cancelling">Cancelling</option>
              <option value="completed">Completed</option>
              <option value="failed">Failed</option>
              <option value="cancelled">Cancelled</option>
            </select>
            {writable ? (
              <Dialog open={open} onOpenChange={setOpen}>
                <DialogTrigger asChild>
                  <Button size="sm" disabled={targets.length === 0}>
                    <Plus className="h-4 w-4" aria-hidden="true" />
                    New scan
                  </Button>
                </DialogTrigger>
                <DialogContent className="max-w-xl">
                  <DialogHeader>
                    <DialogTitle>Configure new scan</DialogTitle>
                    <DialogDescription>
                      Scope is strictly locked to the selected target&apos;s verified domain and
                      path prefix. Arbitrary URL overrides are disabled.
                    </DialogDescription>
                  </DialogHeader>
                  <form onSubmit={(e) => void handleCreate(e)} className="space-y-4">
                    {formError ? <Alert variant="danger">{formError}</Alert> : null}

                    <div className="space-y-1.5">
                      <Label htmlFor="scan_target">Authorized target</Label>
                      <select
                        id="scan_target"
                        className={SELECT_CLS}
                        value={targetId}
                        onChange={(e) => setTargetId(e.target.value)}
                        required
                      >
                        {targets.map((t) => (
                          <option key={t.id} value={t.id}>
                            {t.name} ({t.base_url})
                            {readiness[t.id]?.eligible ? "" : " — Not ready"}
                          </option>
                        ))}
                      </select>
                      {selectedReadiness && !selectedReadiness.eligible ? (
                        <Alert variant="warning" className="mt-2 text-xs">
                          Backend will reject this scan until complete:{" "}
                          {selectedReadiness.reasons.join("; ")}.{" "}
                          <Link href={`/targets/${targetId}`} className="font-semibold underline">
                            Manage target
                          </Link>
                        </Alert>
                      ) : null}
                    </div>

                    <div className="space-y-1.5">
                      <Label htmlFor="scan_profile">Verification profile</Label>
                      <select
                        id="scan_profile"
                        className={SELECT_CLS}
                        value={profile}
                        onChange={(e) => setProfile(e.target.value as ScanProfile)}
                      >
                        <option value="passive">Passive (headers, cookies, discovery only)</option>
                        <option value="low_impact">Low impact (safe active checks — recommended)</option>
                        <option value="intensive">Intensive (extended verification; requires approval)</option>
                      </select>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-3">
                      <div className="space-y-1">
                        <Label htmlFor="max_pages">Max pages</Label>
                        <Input
                          id="max_pages"
                          type="number"
                          min={1}
                          max={500}
                          value={maxPages}
                          onChange={(e) => setMaxPages(e.target.value)}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="max_requests">Max requests</Label>
                        <Input
                          id="max_requests"
                          type="number"
                          min={1}
                          max={10000}
                          value={maxRequests}
                          onChange={(e) => setMaxRequests(e.target.value)}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="max_duration">Timeout (sec)</Label>
                        <Input
                          id="max_duration"
                          type="number"
                          min={10}
                          max={7200}
                          value={maxDuration}
                          onChange={(e) => setMaxDuration(e.target.value)}
                        />
                      </div>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="space-y-1">
                        <Label htmlFor="delay">Request delay (sec)</Label>
                        <Input
                          id="delay"
                          type="number"
                          step="0.1"
                          min={0}
                          max={10}
                          value={delay}
                          onChange={(e) => setDelay(e.target.value)}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="threads">Worker threads</Label>
                        <Input
                          id="threads"
                          type="number"
                          min={1}
                          max={20}
                          value={threads}
                          onChange={(e) => setThreads(e.target.value)}
                        />
                      </div>
                    </div>

                    <div className="space-y-1">
                      <Label htmlFor="idempotency_key">Idempotency key (optional)</Label>
                      <Input
                        id="idempotency_key"
                        value={idempotencyKey}
                        onChange={(e) => setIdempotencyKey(e.target.value)}
                        placeholder="Prevents duplicate jobs on retry"
                      />
                    </div>

                    <label className="flex items-center gap-2 text-sm text-[var(--text)]">
                      <input
                        type="checkbox"
                        checked={renderJs}
                        onChange={(e) => setRenderJs(e.target.checked)}
                        className="h-4 w-4 rounded border-[var(--border)]"
                      />
                      Enable Playwright JavaScript rendering inside the worker
                    </label>

                    <div className="flex justify-end gap-2">
                      <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                        Cancel
                      </Button>
                      <Button type="submit" disabled={submitting}>
                        <Play className="h-3.5 w-3.5" aria-hidden="true" />
                        {submitting ? "Queuing..." : "Start scan"}
                      </Button>
                    </div>
                  </form>
                </DialogContent>
              </Dialog>
            ) : null}
          </div>
        }
      />

      {error ? (
        <div className="mb-4">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : null}

      {!user?.email_verified ? (
        <Alert variant="warning">Verify your email address before viewing or launching scans.</Alert>
      ) : loading ? (
        <Skeleton className="h-64 w-full" />
      ) : scans.length === 0 ? (
        <EmptyState
          title="No scans recorded"
          description={
            targets.length === 0
              ? "Add and verify a target with active written authorization before creating a scan."
              : "Launch a scan against one of your authorized targets to discover and verify findings."
          }
          action={
            targets.length === 0 ? (
              <Button asChild size="sm">
                <Link href="/targets">Go to targets</Link>
              </Button>
            ) : writable ? (
              <Button size="sm" onClick={() => setOpen(true)}>
                <Plus className="h-4 w-4" aria-hidden="true" />
                Launch first scan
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
                  <TableHead>Profile</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Progress</TableHead>
                  <TableHead>Coverage</TableHead>
                  <TableHead>Started</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scans.map((scan) => {
                  const target = targetById.get(scan.target_id);
                  return (
                    <TableRow key={scan.id}>
                      <TableCell>
                        <Link
                          href={`/scans/${scan.id}`}
                          className="font-medium text-[var(--text)] hover:text-[var(--primary)]"
                        >
                          {target?.name ?? scan.target_id.slice(0, 8)}
                        </Link>
                        <div className="font-mono text-xs text-[var(--text-subtle)]">
                          {target?.hostname ?? scan.id.slice(0, 8)}
                        </div>
                      </TableCell>
                      <TableCell className="capitalize">{scan.profile.replaceAll("_", " ")}</TableCell>
                      <TableCell>
                        <ScanStatusBadge status={scan.status} />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[var(--surface-muted)]">
                            <div
                              className="h-full bg-[var(--primary)] transition-all"
                              style={{ width: `${Math.min(100, Math.max(0, scan.progress_pct))}%` }}
                            />
                          </div>
                          <span className="text-xs text-[var(--text-subtle)]">
                            {scan.progress_pct}%
                          </span>
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-[var(--text-subtle)]">
                        {scan.pages_crawled} pages · {scan.requests_sent} req
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-[var(--text-subtle)]">
                        {formatDate(scan.started_at ?? scan.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button asChild variant="ghost" size="sm">
                          <Link href={`/scans/${scan.id}`}>
                            Details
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

export default function ScansPage() {
  return (
    <React.Suspense fallback={<Skeleton className="h-64 w-full" />}>
      <ScansContent />
    </React.Suspense>
  );
}
