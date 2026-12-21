import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { ACCESS_COOKIE, REFRESH_COOKIE, clearAuthCookies, setAuthCookies } from "@/lib/cookies";

const ALLOWED_PREFIXES = new Set([
  "auth",
  "organizations",
  "projects",
  "targets",
  "scans",
  "findings",
  "health",
]);

export function getBackendBaseUrl(): string {
  return (process.env.SCANSPHERE_API_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
}

export function isAllowedBackendPath(segments: string[]): boolean {
  if (!segments.length) return false;
  const first = segments[0];
  if (!ALLOWED_PREFIXES.has(first)) return false;
  return segments.every(
    (seg) =>
      seg.length > 0 &&
      seg !== "." &&
      seg !== ".." &&
      !seg.includes("/") &&
      !seg.includes("\\") &&
      !seg.includes("\0"),
  );
}

interface TokenPair {
  access_token: string;
  refresh_token: string;
  expires_in: number;
}

async function refreshWithBackend(refreshToken: string): Promise<TokenPair | null> {
  try {
    const res = await fetch(`${getBackendBaseUrl()}/api/v1/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refreshToken }),
      cache: "no-store",
    });
    if (!res.ok) return null;
    const data = (await res.json()) as TokenPair;
    if (!data.access_token || !data.refresh_token) return null;
    return data;
  } catch {
    return null;
  }
}

export async function proxyAuthenticatedRequest(
  request: Request,
  pathSegments: string[],
  search: string,
): Promise<NextResponse> {
  if (!isAllowedBackendPath(pathSegments)) {
    return NextResponse.json(
      { error: { code: 400, message: "Disallowed API path." } },
      { status: 400 },
    );
  }

  const cookieStore = await cookies();
  let accessToken = cookieStore.get(ACCESS_COOKIE)?.value;
  const refreshToken = cookieStore.get(REFRESH_COOKIE)?.value;
  const url = `${getBackendBaseUrl()}/api/v1/${pathSegments.join("/")}${search}`;

  const method = request.method.toUpperCase();
  const body =
    method === "GET" || method === "HEAD" || method === "DELETE"
      ? undefined
      : await request.text();

  const forward = async (token?: string) => {
    const headers: Record<string, string> = {};
    const contentType = request.headers.get("content-type");
    if (contentType) headers["Content-Type"] = contentType;
    const idemKey = request.headers.get("idempotency-key");
    if (idemKey) headers["Idempotency-Key"] = idemKey;
    if (token) headers["Authorization"] = `Bearer ${token}`;

    return fetch(url, {
      method,
      headers,
      body: body && body.length > 0 ? body : undefined,
      cache: "no-store",
    });
  };

  let rotatedTokens: TokenPair | null = null;
  let backendRes: Response;
  try {
    backendRes = await forward(accessToken);
  } catch {
    return NextResponse.json(
      { error: { code: 502, message: "Unable to reach ScanSphere backend API." } },
      { status: 502 },
    );
  }

  if (backendRes.status === 401 && refreshToken) {
    rotatedTokens = await refreshWithBackend(refreshToken);
    if (rotatedTokens) {
      accessToken = rotatedTokens.access_token;
      try {
        backendRes = await forward(accessToken);
      } catch {
        return NextResponse.json(
          { error: { code: 502, message: "Unable to reach ScanSphere backend API." } },
          { status: 502 },
        );
      }
    }
  }

  const responseBody = backendRes.status === 204 ? null : await backendRes.text();
  const nextRes = new NextResponse(responseBody, {
    status: backendRes.status,
    headers: {
      "Content-Type": backendRes.headers.get("content-type") || "application/json",
      "Cache-Control": "no-store",
    },
  });

  if (rotatedTokens) {
    setAuthCookies(
      nextRes,
      rotatedTokens.access_token,
      rotatedTokens.refresh_token,
      rotatedTokens.expires_in,
    );
  } else if (backendRes.status === 401 && !rotatedTokens && (accessToken || refreshToken)) {
    clearAuthCookies(nextRes);
  }

  return nextRes;
}
