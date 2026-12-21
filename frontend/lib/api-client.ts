import type { ApiErrorEnvelope } from "@/types/api";

export class ApiError extends Error {
  status: number;
  details: Array<{ field: string; message: string; type: string }>;

  constructor(
    status: number,
    message: string,
    details: Array<{ field: string; message: string; type: string }> = [],
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers,
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "Network error. Please verify your connection and try again.");
  }

  if (res.status === 204) {
    return undefined as T;
  }

  const contentType = res.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const payload = isJson ? await res.json().catch(() => null) : null;

  if (!res.ok) {
    const errEnv = (payload || {}) as ApiErrorEnvelope;
    const message =
      errEnv.error?.message ||
      errEnv.detail ||
      (res.status === 401
        ? "Your session has expired. Please sign in again."
        : res.status === 403
          ? "You do not have permission to perform this action."
          : `Request failed with status ${res.status}.`);
    throw new ApiError(res.status, message, errEnv.error?.details || []);
  }

  return payload as T;
}

export function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  }
  const str = search.toString();
  return str ? `?${str}` : "";
}
