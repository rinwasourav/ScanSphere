"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowRight, Search } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { findingsService } from "@/services/findings";
import { formatDate } from "@/lib/utils";
import type { Finding } from "@/types/api";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Alert, Skeleton } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  ConfidenceBadge,
  EmptyState,
  ErrorState,
  LifecycleBadge,
  PageHeader,
  SeverityBadge,
} from "@/components/shared/badges";

const SELECT_CLS =
  "h-9 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 text-xs text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)]";

export default function FindingsPage() {
  const { user, activeOrg } = useAuth();
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const [query, setQuery] = React.useState("");
  const [severity, setSeverity] = React.useState("");
  const [confidence, setConfidence] = React.useState("");
  const [lifecycle, setLifecycle] = React.useState("");
  const [verification, setVerification] = React.useState("");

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
      const list = await findingsService.list({
        severity: severity || undefined,
        confidence: confidence || undefined,
        lifecycle_status: lifecycle || undefined,
        verification_status: verification || undefined,
        limit: 200,
      });
      setFindings(orgId ? list.filter((f) => f.organization_id === orgId) : list);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings.");
    } finally {
      setLoading(false);
    }
  }, [orgId, confidence, lifecycle, severity, emailVerified, verification]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void load();
    }, 0);
    return () => window.clearTimeout(id);
  }, [load]);

  const trimmed = query.trim().toLowerCase();
  const filtered = trimmed
    ? findings.filter(
        (f) =>
          f.title.toLowerCase().includes(trimmed) ||
          f.endpoint.toLowerCase().includes(trimmed) ||
          f.vulnerability_type.toLowerCase().includes(trimmed) ||
          f.parameter.toLowerCase().includes(trimmed),
      )
    : findings;

  return (
    <div>
      <PageHeader
        title="Findings"
        description="Severity and confidence are tracked independently. Review sanitized evidence and manage remediation status."
      />

      <Card className="mb-4">
        <CardContent className="flex flex-col gap-3 p-4 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-subtle)]"
              aria-hidden="true"
            />
            <Input
              aria-label="Search findings"
              className="pl-9"
              placeholder="Search title, endpoint, parameter, or type..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <select
              aria-label="Filter by severity"
              className={SELECT_CLS}
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              <option value="">All severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFO">Info</option>
            </select>
            <select
              aria-label="Filter by confidence"
              className={SELECT_CLS}
              value={confidence}
              onChange={(e) => setConfidence(e.target.value)}
            >
              <option value="">All confidence</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              aria-label="Filter by lifecycle status"
              className={SELECT_CLS}
              value={lifecycle}
              onChange={(e) => setLifecycle(e.target.value)}
            >
              <option value="">All lifecycle</option>
              <option value="new">New</option>
              <option value="existing">Existing</option>
              <option value="fixed">Fixed</option>
              <option value="reopened">Reopened</option>
              <option value="accepted_risk">Accepted risk</option>
            </select>
            <select
              aria-label="Filter by verification status"
              className={SELECT_CLS}
              value={verification}
              onChange={(e) => setVerification(e.target.value)}
            >
              <option value="">All verification</option>
              <option value="confirmed">Confirmed</option>
              <option value="needs_verification">Needs verification</option>
              <option value="potential">Potential</option>
              <option value="false_positive">False positive</option>
              <option value="not_reproducible">Not reproducible</option>
              <option value="accepted_risk">Accepted risk</option>
              <option value="fixed">Fixed</option>
              <option value="reopened">Reopened</option>
            </select>
          </div>
        </CardContent>
      </Card>

      {error ? (
        <div className="mb-4">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : null}

      {!user?.email_verified ? (
        <Alert variant="warning">Verify your email address before viewing findings.</Alert>
      ) : loading ? (
        <Skeleton className="h-72 w-full" />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No findings match your filters"
          description={
            findings.length === 0
              ? "Run an authorized scan to populate vulnerability findings."
              : "Adjust your search term or status filters to see more findings."
          }
        />
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Finding</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Verification</TableHead>
                  <TableHead>Lifecycle</TableHead>
                  <TableHead>Last Seen</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((f) => (
                  <TableRow key={f.id}>
                    <TableCell>
                      <Link
                        href={`/findings/${f.id}`}
                        className="font-medium text-[var(--text)] hover:text-[var(--primary)]"
                      >
                        {f.title}
                      </Link>
                      <div className="mt-0.5 max-w-xs truncate font-mono text-xs text-[var(--text-subtle)]">
                        {f.http_method} {f.endpoint}
                        {f.parameter ? ` (${f.parameter})` : ""}
                      </div>
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={f.severity} />
                    </TableCell>
                    <TableCell>
                      <ConfidenceBadge confidence={f.confidence} />
                    </TableCell>
                    <TableCell>
                      <Badge variant="default">{f.verification_status.replaceAll("_", " ")}</Badge>
                    </TableCell>
                    <TableCell>
                      <LifecycleBadge status={f.lifecycle_status} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-[var(--text-subtle)]">
                      {formatDate(f.last_seen_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button asChild variant="ghost" size="sm">
                        <Link href={`/findings/${f.id}`}>
                          Inspect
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
