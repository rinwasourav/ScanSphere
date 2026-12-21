import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { AlertCircle, FolderOpen } from "lucide-react";
import type { Confidence, LifecycleStatus, ScanStatus, Severity } from "@/types/api";

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const s = severity.toUpperCase();
  const variant =
    s === "CRITICAL"
      ? "danger"
      : s === "HIGH"
        ? "orange"
        : s === "MEDIUM"
          ? "warning"
          : s === "LOW"
            ? "primary"
            : "default";
  return <Badge variant={variant}>{s}</Badge>;
}

export function ConfidenceBadge({ confidence }: { confidence: Confidence | string }) {
  const c = confidence.toLowerCase();
  const variant = c === "high" ? "success" : c === "medium" ? "warning" : "default";
  return <Badge variant={variant}>{c} confidence</Badge>;
}

export function LifecycleBadge({ status }: { status: LifecycleStatus | string }) {
  const s = status.toLowerCase();
  const variant =
    s === "new"
      ? "danger"
      : s === "reopened"
        ? "orange"
        : s === "fixed"
          ? "success"
          : s === "accepted_risk"
            ? "default"
            : "primary";
  return <Badge variant={variant}>{s.replaceAll("_", " ")}</Badge>;
}

export function ScanStatusBadge({ status }: { status: ScanStatus | string }) {
  const s = status.toLowerCase();
  const variant =
    s === "completed"
      ? "success"
      : s === "failed"
        ? "danger"
        : s === "cancelled"
          ? "default"
          : s === "cancelling"
            ? "warning"
            : "primary";
  return <Badge variant={variant}>{s.replaceAll("_", " ")}</Badge>;
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-[var(--text)]">{title}</h1>
        {description ? (
          <p className="mt-1 text-sm text-[var(--text-subtle)]">{description}</p>
        ) : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-[var(--border)] bg-[var(--surface)] px-6 py-12 text-center">
      <FolderOpen className="mb-3 h-8 w-8 text-[var(--text-subtle)]" aria-hidden="true" />
      <h3 className="text-sm font-semibold text-[var(--text)]">{title}</h3>
      <p className="mt-1 max-w-md text-sm text-[var(--text-subtle)]">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-col items-start gap-3 rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-900 dark:border-red-900 dark:bg-red-950/50 dark:text-red-200 sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="flex items-start gap-2.5">
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <span>{message}</span>
      </div>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-800 hover:bg-red-50 dark:border-red-800 dark:bg-red-950 dark:text-red-200"
        >
          Retry
        </button>
      ) : null}
    </div>
  );
}
