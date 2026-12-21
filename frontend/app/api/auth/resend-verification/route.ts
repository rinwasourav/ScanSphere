import { NextResponse } from "next/server";
import { getBackendBaseUrl } from "@/lib/bff";

export async function POST(request: Request) {
  const body = await request.text();
  try {
    const backendRes = await fetch(`${getBackendBaseUrl()}/api/v1/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      cache: "no-store",
    });
    const text = await backendRes.text();
    return new NextResponse(text, {
      status: backendRes.status,
      headers: {
        "Content-Type": backendRes.headers.get("content-type") || "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { error: { code: 502, message: "Unable to reach ScanSphere backend API." } },
      { status: 502 },
    );
  }
}
