"use client";

import * as React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import {
  ArrowLeft,
  CheckCircle2,
  FileCheck2,
  Globe,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { targetsService } from "@/services/targets";
import { authorizationSchema } from "@/lib/validators";
import { canAdmin, canWrite, formatDate } from "@/lib/utils";
import type {
  AuthorizationRecord,
  ScanReadiness,
  Target,
  VerificationChallenge,
} from "@/types/api";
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
import { ErrorState, PageHeader } from "@/components/shared/badges";
import { CopyButton } from "@/components/shared/copy-button";

const TEXTAREA_CLS =
  "min-h-[76px] w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-sm text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]";

function defaultExpiryInput(): string {
  const d = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  return d.toISOString().slice(0, 16);
}

export default function TargetDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const { activeOrg } = useAuth();
  const targetId = params.id;

  const [target, setTarget] = React.useState<Target | null>(null);
  const [challenge, setChallenge] = React.useState<VerificationChallenge | null>(null);
  const [readiness, setReadiness] = React.useState<ScanReadiness | null>(null);
  const [authorizations, setAuthorizations] = React.useState<AuthorizationRecord[]>([]);
  const [renderedAt, setRenderedAt] = React.useState(() => Date.now());
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [feedback, setFeedback] = React.useState<{ type: "success" | "warning" | "danger"; text: string } | null>(null);
  const [verifying, setVerifying] = React.useState(false);

  const [authOpen, setAuthOpen] = React.useState(false);
  const [approverName, setApproverName] = React.useState("");
  const [referenceDoc, setReferenceDoc] = React.useState("");
  const [scopeNotes, setScopeNotes] = React.useState("");
  const [roe, setRoe] = React.useState("");
  const [expiresAt, setExpiresAt] = React.useState(defaultExpiryInput);
  const [attested, setAttested] = React.useState(false);
  const [authError, setAuthError] = React.useState<string | null>(null);
  const [savingAuth, setSavingAuth] = React.useState(false);

  const writable = canWrite(activeOrg?.role);
  const isAdmin = canAdmin(activeOrg?.role);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [t, c, r, auths] = await Promise.all([
        targetsService.get(targetId),
        targetsService.getChallenge(targetId).catch(() => null),
        targetsService.getScanReadiness(targetId).catch(() => null),
        targetsService.listAuthorizations(targetId),
      ]);
      setTarget(t);
      setChallenge(c);
      setReadiness(r);
      setAuthorizations(auths);
      setRenderedAt(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load target.");
    } finally {
      setLoading(false);
    }
  }, [targetId]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const handleVerify = async () => {
    setVerifying(true);
    setFeedback(null);
    try {
      const result = await targetsService.verify(targetId);
      setFeedback({
        type: result.verified ? "success" : "warning",
        text: result.detail || (result.verified ? "Domain ownership verified." : "Verification check did not find the required proof yet."),
      });
      await load();
    } catch (err) {
      setFeedback({
        type: "danger",
        text: err instanceof Error ? err.message : "Verification request failed.",
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleRecordAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = authorizationSchema.safeParse({
      approver_name: approverName,
      reference_document: referenceDoc,
      scope_notes: scopeNotes,
      rules_of_engagement: roe,
      expires_at: expiresAt,
      attested_permission: attested,
    });
    if (!parsed.success) {
      setAuthError(parsed.error.issues[0]?.message ?? "Invalid authorization record.");
      return;
    }
    const isoExpiry = new Date(parsed.data.expires_at).toISOString();
    setAuthError(null);
    setSavingAuth(true);
    try {
      await targetsService.recordAuthorization(targetId, {
        approver_name: parsed.data.approver_name,
        reference_document: parsed.data.reference_document,
        scope_notes: parsed.data.scope_notes,
        rules_of_engagement: parsed.data.rules_of_engagement,
        expires_at: isoExpiry,
        attested_permission: true,
      });
      setApproverName("");
      setReferenceDoc("");
      setScopeNotes("");
      setRoe("");
      setAttested(false);
      setAuthOpen(false);
      setFeedback({ type: "success", text: "Written testing authorization recorded." });
      await load();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Failed to record authorization.");
    } finally {
      setSavingAuth(false);
    }
  };

  const handleDelete = async () => {
    if (!window.confirm("Delete this target? Scans and findings linked to it may be removed.")) {
      return;
    }
    try {
      await targetsService.remove(targetId);
      router.replace("/targets");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete target.");
    }
  };

  if (loading) return <Skeleton className="h-96 w-full" />;
  if (error && !target) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!target) return null;

  return (
    <div>
      <Link
        href="/targets"
        className="mb-3 inline-flex items-center gap-1.5 text-sm text-[var(--text-subtle)] hover:text-[var(--text)]"
      >
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to targets
      </Link>

      <PageHeader
        title={target.name}
        description={target.base_url}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {readiness?.eligible && writable ? (
              <Button asChild size="sm">
                <Link href={`/scans?target=${encodeURIComponent(target.id)}`}>Launch scan</Link>
              </Button>
            ) : null}
            {isAdmin ? (
              <Button variant="destructive" size="sm" onClick={() => void handleDelete()}>
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Delete
              </Button>
            ) : null}
          </div>
        }
      />

      {feedback ? (
        <Alert variant={feedback.type} className="mb-4">
          {feedback.text}
        </Alert>
      ) : null}
      {error ? (
        <div className="mb-4">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : null}

      <Card className="mb-6">
        <CardContent className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            {readiness?.eligible ? (
              <ShieldCheck className="mt-0.5 h-6 w-6 shrink-0 text-emerald-600" aria-hidden="true" />
            ) : (
              <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-amber-600" aria-hidden="true" />
            )}
            <div>
              <h2 className="text-sm font-semibold text-[var(--text)]">
                {readiness?.eligible
                  ? "Ready for authorized scanning"
                  : "Scanning blocked until both requirements are met"}
              </h2>
              <p className="mt-1 text-xs text-[var(--text-subtle)]">
                ScanSphere strictly separates <strong>domain ownership verification</strong> from{" "}
                <strong>written permission to perform security testing</strong>.
              </p>
              {readiness && readiness.reasons.length > 0 ? (
                <ul className="mt-2 list-disc pl-4 text-xs text-amber-800 dark:text-amber-300">
                  {readiness.reasons.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            <Badge variant={readiness?.ownership_verified ? "success" : "warning"}>
              1. Ownership: {readiness?.ownership_verified ? "Verified" : "Pending"}
            </Badge>
            <Badge variant={readiness?.has_active_authorization ? "success" : "danger"}>
              2. Authorization: {readiness?.has_active_authorization ? "Active" : "Required"}
            </Badge>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <Globe className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
                Step 1: Domain Ownership Verification
              </CardTitle>
              <Badge variant={target.verification_status === "verified" ? "success" : "warning"}>
                {target.verification_status}
              </Badge>
            </div>
            <CardDescription>
              Proves technical control over <span className="font-mono">{target.hostname}</span>{" "}
              (method: {target.verification_method === "dns_txt" ? "DNS TXT" : "HTTP file"}).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <dl className="grid grid-cols-2 gap-3 rounded-md bg-[var(--surface-muted)]/60 p-3 text-xs">
              <div>
                <dt className="text-[var(--text-subtle)]">Path prefix</dt>
                <dd className="mt-0.5 font-mono font-medium text-[var(--text)]">{target.path_prefix || "/"}</dd>
              </div>
              <div>
                <dt className="text-[var(--text-subtle)]">Subdomains allowed</dt>
                <dd className="mt-0.5 font-medium text-[var(--text)]">
                  {target.allow_subdomains ? "Yes" : "No"}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--text-subtle)]">Verified at</dt>
                <dd className="mt-0.5 text-[var(--text)]">{formatDate(target.verified_at)}</dd>
              </div>
              <div>
                <dt className="text-[var(--text-subtle)]">Target status</dt>
                <dd className="mt-0.5 text-[var(--text)]">{target.status}</dd>
              </div>
            </dl>

            {challenge ? (
              <div className="space-y-3">
                <div className="rounded-md border border-[var(--border)] p-3">
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[var(--text)]">
                      Option A — DNS TXT Record
                    </span>
                    <CopyButton value={challenge.dns_record_value} label="Copy value" />
                  </div>
                  <p className="text-xs text-[var(--text-subtle)]">Record name:</p>
                  <code className="mt-0.5 block break-all rounded bg-[var(--surface-muted)] px-2 py-1 text-xs">
                    {challenge.dns_record_name}
                  </code>
                  <p className="mt-2 text-xs text-[var(--text-subtle)]">TXT value:</p>
                  <code className="mt-0.5 block break-all rounded bg-[var(--surface-muted)] px-2 py-1 text-xs">
                    {challenge.dns_record_value}
                  </code>
                </div>

                <div className="rounded-md border border-[var(--border)] p-3">
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[var(--text)]">
                      Option B — HTTP Verification File
                    </span>
                    <CopyButton value={challenge.http_file_content} label="Copy content" />
                  </div>
                  <p className="text-xs text-[var(--text-subtle)]">Host at URL path:</p>
                  <code className="mt-0.5 block break-all rounded bg-[var(--surface-muted)] px-2 py-1 text-xs">
                    {challenge.http_file_path}
                  </code>
                  <p className="mt-2 text-xs text-[var(--text-subtle)]">File contents:</p>
                  <code className="mt-0.5 block break-all rounded bg-[var(--surface-muted)] px-2 py-1 text-xs">
                    {challenge.http_file_content}
                  </code>
                </div>
              </div>
            ) : (
              <p className="text-xs text-[var(--text-subtle)]">
                Verification challenge details are not available for this role or state.
              </p>
            )}

            {writable ? (
              <Button
                type="button"
                variant="outline"
                onClick={() => void handleVerify()}
                disabled={verifying}
                className="w-full"
              >
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                {verifying ? "Checking verification proof..." : "Run ownership verification"}
              </Button>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <FileCheck2 className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
                Step 2: Written Testing Authorization
              </CardTitle>
              {writable ? (
                <Dialog open={authOpen} onOpenChange={setAuthOpen}>
                  <DialogTrigger asChild>
                    <Button size="sm" variant="outline">
                      Record authorization
                    </Button>
                  </DialogTrigger>
                  <DialogContent>
                    <DialogHeader>
                      <DialogTitle>Record written authorization</DialogTitle>
                      <DialogDescription>
                        Document signed approval before any active security testing is scheduled.
                      </DialogDescription>
                    </DialogHeader>
                    <form onSubmit={(e) => void handleRecordAuth(e)} className="space-y-3.5">
                      {authError ? <Alert variant="danger">{authError}</Alert> : null}
                      <div className="space-y-1.5">
                        <Label htmlFor="approver_name">Approver name</Label>
                        <Input
                          id="approver_name"
                          value={approverName}
                          onChange={(e) => setApproverName(e.target.value)}
                          placeholder="Jane Doe, CISO"
                          required
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="ref_doc">Reference document / ticket</Label>
                        <Input
                          id="ref_doc"
                          value={referenceDoc}
                          onChange={(e) => setReferenceDoc(e.target.value)}
                          placeholder="SOW-2026-042"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="expires_at">Authorization expires at</Label>
                        <Input
                          id="expires_at"
                          type="datetime-local"
                          value={expiresAt}
                          onChange={(e) => setExpiresAt(e.target.value)}
                          required
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="scope_notes">Scope notes</Label>
                        <textarea
                          id="scope_notes"
                          className={TEXTAREA_CLS}
                          value={scopeNotes}
                          onChange={(e) => setScopeNotes(e.target.value)}
                          placeholder="Approved hosts, paths, and excluded endpoints"
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="roe">Rules of engagement</Label>
                        <textarea
                          id="roe"
                          className={TEXTAREA_CLS}
                          value={roe}
                          onChange={(e) => setRoe(e.target.value)}
                          placeholder="Testing window, rate limits, emergency contact"
                        />
                      </div>
                      <label className="flex items-start gap-2 rounded-md border border-[var(--border)] bg-[var(--surface-muted)]/50 p-3 text-xs text-[var(--text)]">
                        <input
                          type="checkbox"
                          checked={attested}
                          onChange={(e) => setAttested(e.target.checked)}
                          className="mt-0.5 h-4 w-4 rounded border-[var(--border)]"
                        />
                        <span>
                          I attest that our organization holds explicit written permission to
                          perform authorized security assessment on this target.
                        </span>
                      </label>
                      <div className="flex justify-end gap-2">
                        <Button type="button" variant="outline" onClick={() => setAuthOpen(false)}>
                          Cancel
                        </Button>
                        <Button type="submit" disabled={savingAuth}>
                          {savingAuth ? "Saving..." : "Save authorization"}
                        </Button>
                      </div>
                    </form>
                  </DialogContent>
                </Dialog>
              ) : null}
            </div>
            <CardDescription>
              Even after verifying ownership, explicit non-expired written authorization is
              required to start a scan.
            </CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            {authorizations.length === 0 ? (
              <div className="p-6 text-sm text-[var(--text-subtle)]">
                No written authorization records yet. Record signed permission to unlock scanning.
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Approver</TableHead>
                    <TableHead>Reference</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {authorizations.map((a) => {
                    const expired = new Date(a.expires_at).getTime() <= renderedAt;
                    const revoked = Boolean(a.revoked_at);
                    const soon =
                      !expired &&
                      !revoked &&
                      new Date(a.expires_at).getTime() - renderedAt < 7 * 24 * 60 * 60 * 1000;
                    return (
                      <TableRow key={a.id}>
                        <TableCell>
                          <div className="font-medium">{a.approver_name}</div>
                          {a.scope_notes ? (
                            <div className="max-w-[200px] truncate text-xs text-[var(--text-subtle)]">
                              {a.scope_notes}
                            </div>
                          ) : null}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-[var(--text-subtle)]">
                          {a.reference_document || "—"}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-xs">
                          {formatDate(a.expires_at)}
                        </TableCell>
                        <TableCell>
                          {revoked ? (
                            <Badge variant="danger">Revoked</Badge>
                          ) : expired ? (
                            <Badge variant="danger">Expired</Badge>
                          ) : soon ? (
                            <Badge variant="warning">Expiring soon</Badge>
                          ) : (
                            <Badge variant="success">Active</Badge>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
