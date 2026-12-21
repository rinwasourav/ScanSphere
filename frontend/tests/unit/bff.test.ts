import { describe, expect, it, vi } from "vitest";

vi.mock("next/headers", () => ({
  cookies: vi.fn(),
}));

import { isAllowedBackendPath } from "@/lib/bff";

describe("BFF path allowlist", () => {
  it("allows valid ScanSphere API prefixes", () => {
    expect(isAllowedBackendPath(["projects"])).toBe(true);
    expect(isAllowedBackendPath(["targets", "abc-123", "verify"])).toBe(true);
    expect(isAllowedBackendPath(["scans", "s1", "cancel"])).toBe(true);
    expect(isAllowedBackendPath(["findings", "f1"])).toBe(true);
    expect(isAllowedBackendPath(["organizations", "o1", "audit-logs"])).toBe(true);
    expect(isAllowedBackendPath(["auth", "me"])).toBe(true);
  });

  it("blocks disallowed prefixes and path traversal attempts", () => {
    expect(isAllowedBackendPath([])).toBe(false);
    expect(isAllowedBackendPath(["admin"])).toBe(false);
    expect(isAllowedBackendPath(["internal", "secrets"])).toBe(false);
    expect(isAllowedBackendPath(["targets", "..", "admin"])).toBe(false);
    expect(isAllowedBackendPath(["projects", "."])).toBe(false);
    expect(isAllowedBackendPath(["projects", "a/b"])).toBe(false);
    expect(isAllowedBackendPath(["projects", "a\\b"])).toBe(false);
    expect(isAllowedBackendPath(["projects", "a\0b"])).toBe(false);
    expect(isAllowedBackendPath(["projects", ""])).toBe(false);
  });
});
