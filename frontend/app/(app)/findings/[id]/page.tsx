"use client";

import * as React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, ShieldAlert } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { findingsService } from "@/services/findings";
import { canWrite, formatDate } from "@/lib/utils";
import type { FindingDetail, LifecycleStatus, VerificationStatus } from "@/types/api";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Alert, Skeleton } from "@/components/ui/alert";
import {
  ConfidenceBadge,
  ErrorState,
  LifecycleBadge,
  PageHeader,
  SeverityBadge,
} from "@/components/shared/badges";
import { CopyButton } from "@/components/shared/copy-button";

const SELECT_CLS =
  "h-9 w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-sm text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]";

export default function FindingDetailPage() {
  const params = useParams<{ id: string }>();
  const findingId = params.id;
  const { activeOrg } = useAuth();

  const [finding, setFinding] = React.useState<FindingDetail | null>(null);
  const [lifecycle, setLifecycle] = React.useState<LifecycleStatus>("new");
  const [verification, setVerification] = React.useState<VerificationStatus>("potential");
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [feedback, setFeedback] = React.useState<string | null>(null);

  const writable = canWrite(activeOrg?.role);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const detail = await findingsService.get(findingId);
      setFinding(detail);
      setLifecycle(detail.lifecycle_status);
      setVerification(detail.verification_status);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load finding.");
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const handleUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFeedback(null);
    setError(null);
    try {
      await findingsService.update(findingId, {
        lifecycle_status: lifecycle,
        verification_status: verification,
      });
      setFeedback("Finding status updated.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update finding.");
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <Skeleton className="h-96 w-full" />;
  if (error && !finding) return <ErrorState message={error} onRetry={() => void load()} />;
  if (!finding) return null;

  return (
    <div>
      <Link
        href="/findings"
        className="mb-3 inline-flex items-center gap-1.5 text-sm text-[var(--text-subtle)] hover:text-[var(--text)]"
      >
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to findings
      </Link>

      <PageHeader
        title={finding.title}
        description={`${finding.vulnerability_type} · ${finding.http_method} ${finding.endpoint}`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <ConfidenceBadge confidence={finding.confidence} />
            <LifecycleBadge status={finding.lifecycle_status} />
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

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Summary & Remediation</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 text-sm">
              <div>
                <h3 className="font-semibold text-[var(--text)]">Description</h3>
                <p className="mt-1 whitespace-pre-wrap text-[var(--text-muted)]">
                  {finding.description || "No description provided."}
                </p>
              </div>
              <div>
                <h3 className="font-semibold text-[var(--text)]">Remediation Guidance</h3>
                <p className="mt-1 whitespace-pre-wrap text-[var(--text-muted)]">
                  {finding.remediation || "No remediation notes recorded."}
                </p>
              </div>
            </CardContent>
          </Card>

          {finding.curl_poc ? (
            <Card>
              <CardHeader className="flex flex-row items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-base">Sanitized Reproduction Request</CardTitle>
                  <CardDescription>
                    Authentication cookies, bearer tokens, and secrets are redacted before storage.
                  </CardDescription>
                </div>
                <CopyButton value={finding.curl_poc} label="Copy cURL" />
              </CardHeader>
              <CardContent>
                <pre className="overflow-x-auto rounded-md bg-slate-950 p-4 font-mono text-xs text-slate-100">
                  {finding.curl_poc}
                </pre>
              </CardContent>
            </Card>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Sanitized Evidence ({finding.evidence_items.length})</CardTitle>
              <CardDescription>
                Captured technical proof stored with credential redaction applied.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {finding.evidence_items.length === 0 ? (
                <p className="text-sm text-[var(--text-subtle)]">
                  No additional evidence records attached to this finding.
                </p>
              ) : (
                finding.evidence_items.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-md border border-[var(--border)] bg-[var(--surface-muted)]/40 p-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Badge variant="default">{ev.evidence_type}</Badge>
                      <span className="text-[var(--text-subtle)]">
                        {formatDate(ev.captured_at)}
                      </span>
                    </div>
                    {ev.indicator ? (
                      <p className="mt-2 font-medium text-[var(--text)]">
                        Indicator: <span className="font-mono font-normal">{ev.indicator}</span>
                      </p>
                    ) : null}
                    {ev.snippet ? (
                      <pre className="mt-2 overflow-x-auto rounded bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
                        {ev.snippet}
                      </pre>
                    ) : null}
                    {ev.verification_method ? (
                      <p className="mt-2 text-[var(--text-subtle)]">
                        Method: {ev.verification_method}
                      </p>
                    ) : null}
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Lifecycle & Verification</CardTitle>
              <CardDescription>
                Track remediation progress independently of technical confidence.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {writable ? (
                <form onSubmit={(e) => void handleUpdate(e)} className="space-y-4">
                  <div className="space-y-1.5">
                    <Label htmlFor="lifecycle_status">Lifecycle status</Label>
                    <select
                      id="lifecycle_status"
                      className={SELECT_CLS}
                      value={lifecycle}
                      onChange={(e) => setLifecycle(e.target.value as LifecycleStatus)}
                    >
                      <option value="new">New</option>
                      <option value="existing">Existing</option>
                      <option value="fixed">Fixed</option>
                      <option value="reopened">Reopened</option>
                      <option value="accepted_risk">Accepted risk</option>
                    </select>
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="verification_status">Verification status</Label>
                    <select
                      id="verification_status"
                      className={SELECT_CLS}
                      value={verification}
                      onChange={(e) => setVerification(e.target.value as VerificationStatus)}
                    >
                      <option value="potential">Potential</option>
                      <option value="needs_verification">Needs verification</option>
                      <option value="confirmed">Confirmed</option>
                      <option value="false_positive">False positive</option>
                      <option value="not_reproducible">Not reproducible</option>
                      <option value="accepted_risk">Accepted risk</option>
                      <option value="fixed">Fixed</option>
                      <option value="reopened">Reopened</option>
                    </select>
                  </div>
                  <Button type="submit" className="w-full" disabled={saving}>
                    {saving ? "Saving..." : "Update status"}
                  </Button>
                </form>
              ) : (
                <div className="space-y-2 text-sm text-[var(--text-subtle)]">
                  <p>Lifecycle: {finding.lifecycle_status.replaceAll("_", " ")}</p>
                  <p>Verification: {finding.verification_status.replaceAll("_", " ")}</p>
                  <p className="text-xs">Viewers have read-only access to findings.</p>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldAlert className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
                Metadata
              </CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="space-y-2.5 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--text-subtle)]">Parameter</dt>
                  <dd className="font-mono text-[var(--text)]">{finding.parameter || "—"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--text-subtle)]">CVSS Score</dt>
                  <dd className="font-mono text-[var(--text)]">
                    {finding.cvss_score !== null ? finding.cvss_score.toFixed(1) : "—"}
                    {finding.cvss_source ? (
                      <span className="ml-1 text-[var(--text-subtle)]">({finding.cvss_source})</span>
                    ) : null}
                  </dd>
                </div>
                {finding.cvss_vector ? (
                  <div>
                    <dt className="text-[var(--text-subtle)]">CVSS Vector (representative)</dt>
                    <dd className="mt-0.5 break-all font-mono text-[11px] text-[var(--text)]">
                      {finding.cvss_vector}
                    </dd>
                  </div>
                ) : null}
                <div>
                  <dt className="text-[var(--text-subtle)]">Fingerprint</dt>
                  <dd className="mt-0.5 break-all font-mono text-[11px] text-[var(--text)]">
                    {finding.fingerprint}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--text-subtle)]">First seen</dt>
                  <dd className="text-[var(--text)]">{formatDate(finding.first_seen_at)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--text-subtle)]">Last seen</dt>
                  <dd className="text-[var(--text)]">{formatDate(finding.last_seen_at)}</dd>
                </div>
                {finding.resolved_at ? (
                  <div className="flex justify-between gap-2">
                    <dt className="text-[var(--text-subtle)]">Resolved</dt>
                    <dd className="text-[var(--text)]">{formatDate(finding.resolved_at)}</dd>
                  </div>
                ) : null}
              </dl>
              <p className="mt-3 rounded bg-[var(--surface-muted)]/60 p-2 text-[11px] text-[var(--text-subtle)]">
                CVSS scores shown are representative category estimates unless verified
                contextually. Always evaluate confidence alongside severity.
              </p>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
