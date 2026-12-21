import { describe, expect, it } from "vitest";
import {
  addMemberSchema,
  authorizationSchema,
  createScanSchema,
  loginSchema,
  projectSchema,
  registerSchema,
  targetSchema,
} from "@/lib/validators";

describe("auth validators", () => {
  it("validates login credentials", () => {
    expect(loginSchema.safeParse({ email: "user@example.com", password: "secret" }).success).toBe(
      true,
    );
    expect(loginSchema.safeParse({ email: "not-an-email", password: "secret" }).success).toBe(false);
    expect(loginSchema.safeParse({ email: "user@example.com", password: "" }).success).toBe(false);
  });

  it("enforces strong password rules on registration", () => {
    expect(
      registerSchema.safeParse({
        full_name: "Alice Analyst",
        organization_name: "Acme Security",
        email: "alice@example.com",
        password: "short",
      }).success,
    ).toBe(false);

    expect(
      registerSchema.safeParse({
        full_name: "Alice Analyst",
        organization_name: "Acme Security",
        email: "alice@example.com",
        password: "           ",
      }).success,
    ).toBe(false);

    expect(
      registerSchema.safeParse({
        full_name: "Alice Analyst",
        organization_name: "Acme Security",
        email: "alice@example.com",
        password: "ValidLongPassword!23",
      }).success,
    ).toBe(true);
  });
});

describe("domain validators", () => {
  it("rejects non-http(s) target URLs", () => {
    const base = {
      project_id: "proj-1",
      name: "App",
      path_prefix: "/",
      allow_subdomains: false,
      verification_method: "dns_txt" as const,
    };
    expect(targetSchema.safeParse({ ...base, base_url: "javascript:alert(1)" }).success).toBe(
      false,
    );
    expect(targetSchema.safeParse({ ...base, base_url: "ftp://example.com" }).success).toBe(false);
    expect(targetSchema.safeParse({ ...base, base_url: "https://app.example.com" }).success).toBe(
      true,
    );
  });

  it("requires explicit written permission attestation", () => {
    const base = {
      approver_name: "Jane CISO",
      expires_at: "2027-01-01T00:00",
    };
    expect(authorizationSchema.safeParse({ ...base, attested_permission: false }).success).toBe(
      false,
    );
    expect(authorizationSchema.safeParse({ ...base, attested_permission: true }).success).toBe(true);
  });

  it("validates scan configuration bounds", () => {
    expect(
      createScanSchema.safeParse({
        target_id: "t-1",
        profile: "low_impact",
        max_pages: 0,
      }).success,
    ).toBe(false);
    expect(
      createScanSchema.safeParse({
        target_id: "t-1",
        profile: "passive",
        max_pages: 10,
        max_requests: 100,
        max_duration: 300,
        delay: 0.5,
        threads: 2,
        render_js: false,
      }).success,
    ).toBe(true);
  });

  it("validates project and member schemas", () => {
    expect(projectSchema.safeParse({ organization_id: "o-1", name: "Web Portal" }).success).toBe(
      true,
    );
    expect(projectSchema.safeParse({ organization_id: "", name: "A" }).success).toBe(false);
    expect(addMemberSchema.safeParse({ email: "a@b.com", role: "super_admin" }).success).toBe(
      false,
    );
    expect(addMemberSchema.safeParse({ email: "a@b.com", role: "viewer" }).success).toBe(true);
  });
});
