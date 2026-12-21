import * as React from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  ConfidenceBadge,
  EmptyState,
  ErrorState,
  LifecycleBadge,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/shared/badges";

describe("shared badges and states", () => {
  it("renders severity, confidence, lifecycle, and scan status badges", () => {
    render(
      <div>
        <SeverityBadge severity="CRITICAL" />
        <ConfidenceBadge confidence="high" />
        <LifecycleBadge status="accepted_risk" />
        <ScanStatusBadge status="cancelling" />
      </div>,
    );

    expect(screen.getByText("CRITICAL")).toBeInTheDocument();
    expect(screen.getByText("high confidence")).toBeInTheDocument();
    expect(screen.getByText("accepted risk")).toBeInTheDocument();
    expect(screen.getByText("cancelling")).toBeInTheDocument();
  });

  it("renders empty and error states with retry handler", () => {
    const onRetry = vi.fn();
    render(
      <div>
        <EmptyState title="No targets" description="Add a target to begin." />
        <ErrorState message="Backend unreachable" onRetry={onRetry} />
      </div>,
    );

    expect(screen.getByText("No targets")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Backend unreachable");
    screen.getByRole("button", { name: "Retry" }).click();
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
