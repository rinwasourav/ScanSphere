import { describe, expect, it } from "vitest";
import { canAdmin, canWrite, formatDate, formatShortDate, roleLabel } from "@/lib/utils";

describe("utils", () => {
  it("computes RBAC helpers accurately", () => {
    expect(canWrite("super_admin")).toBe(true);
    expect(canWrite("org_admin")).toBe(true);
    expect(canWrite("security_analyst")).toBe(true);
    expect(canWrite("viewer")).toBe(false);
    expect(canWrite(undefined)).toBe(false);

    expect(canAdmin("super_admin")).toBe(true);
    expect(canAdmin("org_admin")).toBe(true);
    expect(canAdmin("security_analyst")).toBe(false);
    expect(canAdmin("viewer")).toBe(false);
  });

  it("formats role labels and dates safely", () => {
    expect(roleLabel("org_admin")).toBe("Org Admin");
    expect(roleLabel("security_analyst")).toBe("Security Analyst");
    expect(formatDate(null)).toBe("—");
    expect(formatDate("invalid-date")).toBe("—");
    expect(formatShortDate("2026-12-20T10:00:00Z")).toContain("2026");
  });
});
