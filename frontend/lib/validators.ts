import { z } from "zod";

export const loginSchema = z.object({
  email: z.string().trim().email("Enter a valid email address."),
  password: z.string().min(1, "Password is required."),
});

export const registerSchema = z.object({
  full_name: z.string().trim().min(1, "Full name is required.").max(150),
  organization_name: z
    .string()
    .trim()
    .min(2, "Organization name must be at least 2 characters.")
    .max(150),
  email: z.string().trim().email("Enter a valid email address."),
  password: z
    .string()
    .min(10, "Password must be at least 10 characters.")
    .max(128)
    .refine((v) => v.trim().length > 0, "Password cannot be whitespace-only."),
});

export const verifyEmailSchema = z.object({
  token: z.string().trim().min(20, "Enter a valid verification token."),
});

export const resendVerificationSchema = z.object({
  email: z.string().trim().email("Enter a valid email address."),
});

export const projectSchema = z.object({
  organization_id: z.string().min(1, "Select an organization."),
  name: z.string().trim().min(2, "Project name must be at least 2 characters.").max(150),
  description: z.string().max(2000).optional().default(""),
});

export const targetSchema = z.object({
  project_id: z.string().min(1, "Select a project."),
  name: z.string().trim().min(2, "Target name must be at least 2 characters.").max(150),
  base_url: z
    .string()
    .trim()
    .url("Enter a valid full URL (e.g. https://app.example.com).")
    .refine(
      (v) => v.startsWith("https://") || v.startsWith("http://"),
      "Only http:// and https:// URLs are permitted.",
    ),
  path_prefix: z.string().trim().max(255).default("/"),
  allow_subdomains: z.boolean().default(false),
  verification_method: z.enum(["dns_txt", "http_file"]).default("dns_txt"),
});

export const authorizationSchema = z.object({
  approver_name: z.string().trim().min(2, "Approver name is required.").max(150),
  reference_document: z.string().trim().max(512).default(""),
  scope_notes: z.string().max(4000).default(""),
  rules_of_engagement: z.string().max(4000).default(""),
  expires_at: z.string().min(1, "Expiration date is required."),
  attested_permission: z.boolean().refine((v) => v === true, {
    message: "You must confirm explicit written permission to test this target.",
  }),
});

export const createScanSchema = z.object({
  target_id: z.string().min(1, "Select an authorized target."),
  profile: z.enum(["passive", "low_impact", "intensive"]).default("low_impact"),
  max_pages: z.coerce.number().int().min(1).max(500).default(15),
  max_requests: z.coerce.number().int().min(1).max(10000).default(300),
  max_duration: z.coerce.number().int().min(10).max(7200).default(600),
  delay: z.coerce.number().min(0).max(10).default(0.2),
  threads: z.coerce.number().int().min(1).max(20).default(3),
  render_js: z.boolean().default(false),
});

export const addMemberSchema = z.object({
  email: z.string().trim().email("Enter a valid email address."),
  role: z.enum(["org_admin", "security_analyst", "viewer"]).default("security_analyst"),
});
