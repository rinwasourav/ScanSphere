import { NextResponse } from "next/server";
import { getBackendBaseUrl } from "@/lib/bff";
import { setAuthCookies } from "@/lib/cookies";

export async function POST(request: Request) {
  const body = await request.text();
  let backendRes: Response;
  try {
    backendRes = await fetch(`${getBackendBaseUrl()}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      cache: "no-store",
    });
  } catch {
    return NextResponse.json(
      { error: { code: 502, message: "Unable to reach ScanSphere backend API." } },
      { status: 502 },
    );
  }

  if (!backendRes.ok) {
    const errText = await backendRes.text();
    return new NextResponse(errText, {
      status: backendRes.status,
      headers: {
        "Content-Type": backendRes.headers.get("content-type") || "application/json",
        "Cache-Control": "no-store",
      },
    });
  }

  const tokens = (await backendRes.json()) as {
    access_token: string;
    refresh_token: string;
    expires_in: number;
  };
  const response = NextResponse.json(
    { authenticated: true, expires_in: tokens.expires_in },
    { status: 200, headers: { "Cache-Control": "no-store" } },
  );
  setAuthCookies(response, tokens.access_token, tokens.refresh_token, tokens.expires_in);
  return response;
}
