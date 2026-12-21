/** TypeScript mirrors of ScanSphere FastAPI Pydantic schemas (Phase 1–2). */

export type Role = "super_admin" | "org_admin" | "security_analyst" | "viewer";

export type ScanProfile = "passive" | "low_impact" | "intensive";

export type ScanStatus =
  | "created"
  | "queued"
  | "running"
  | "verifying"
  | "cancelling"
  | "completed"
  | "failed"
  | "cancelled";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type Confidence = "high" | "medium" | "low";
export type LifecycleStatus = "new" | "existing" | "fixed" | "reopened" | "accepted_risk";
export type VerificationStatus =
  | "potential"
  | "needs_verification"
  | "confirmed"
  | "false_positive"
  | "not_reproducible"
  | "accepted_risk"
  | "fixed"
  | "reopened";

export interface ApiErrorEnvelope {
  error?: {
    code?: number;
    message?: string;
    details?: Array<{ field: string; message: string; type: string }>;
  };
  detail?: string;
}

export interface MembershipSummary {
  organization_id: string;
  organization_name: string;
  role: Role;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  email_verified: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface UserMe extends User {
  memberships: MembershipSummary[];
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  subscription_plan: string;
  created_at: string;
}

export interface Member {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  organization_id: string;
  role: Role;
  created_at: string;
}

export interface AuditLog {
  id: string;
  organization_id: string | null;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string;
  ip_address: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface Project {
  id: string;
  organization_id: string;
  name: string;
  description: string;
  created_by_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface VerificationChallenge {
  method: "dns_txt" | "http_file";
  token: string;
  dns_record_name: string;
  dns_record_value: string;
  http_file_path: string;
  http_file_content: string;
}

export interface Target {
  id: string;
  organization_id: string;
  project_id: string;
  name: string;
  base_url: string;
  hostname: string;
  allow_subdomains: boolean;
  path_prefix: string;
  verification_method: "dns_txt" | "http_file";
  verification_status: string;
  verified_at: string | null;
  status: string;
  created_at: string;
  updated_at: string;
  challenge?: VerificationChallenge | null;
}

export interface TargetVerificationResult {
  verified: boolean;
  method: string;
  verification_status: string;
  verified_at: string | null;
  detail: string;
}

export interface ScanReadiness {
  target_id: string;
  eligible: boolean;
  ownership_verified: boolean;
  has_active_authorization: boolean;
  reasons: string[];
}

export interface AuthorizationRecord {
  id: string;
  organization_id: string;
  target_id: string;
  approved_by_id: string | null;
  approver_name: string;
  scope_notes: string;
  rules_of_engagement: string;
  reference_document: string;
  attested_permission: boolean;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface ScanConfig {
  max_pages: number;
  max_requests: number;
  max_duration: number;
  delay: number;
  threads: number;
  render_js: boolean;
}

export interface Scan {
  id: string;
  organization_id: string;
  project_id: string;
  target_id: string;
  created_by_id: string | null;
  profile: ScanProfile;
  status: ScanStatus;
  progress_pct: number;
  current_stage: string;
  config: Partial<ScanConfig>;
  idempotency_key: string | null;
  pages_crawled: number;
  endpoints_discovered: number;
  requests_sent: number;
  error_message: string;
  cancel_requested_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanJob {
  id: string;
  organization_id: string;
  scan_id: string;
  celery_task_id: string | null;
  worker_id: string;
  status: string;
  attempt: number;
  max_retries: number;
  progress_pct: number;
  heartbeat_at: string | null;
  error_message: string;
  execution_metadata: Record<string, unknown>;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanCancelResponse {
  scan_id: string;
  status: ScanStatus;
  cancel_requested_at: string | null;
  message: string;
}

export interface EvidenceItem {
  id: string;
  organization_id: string;
  finding_id: string;
  scan_id: string | null;
  evidence_type: string;
  indicator: string;
  snippet: string;
  request_metadata: Record<string, unknown>;
  verification_method: string;
  captured_at: string;
  created_at: string;
}

export interface Finding {
  id: string;
  organization_id: string;
  project_id: string;
  target_id: string;
  first_scan_id: string | null;
  last_scan_id: string | null;
  fingerprint: string;
  vulnerability_type: string;
  title: string;
  endpoint: string;
  http_method: string;
  parameter: string;
  severity: Severity;
  confidence: Confidence;
  verification_status: VerificationStatus;
  lifecycle_status: LifecycleStatus;
  cvss_score: number | null;
  cvss_vector: string;
  cvss_source: string;
  description: string;
  remediation: string;
  curl_poc: string;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingDetail extends Finding {
  evidence_items: EvidenceItem[];
}
