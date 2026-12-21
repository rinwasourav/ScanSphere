import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { getBackendBaseUrl } from "@/lib/bff";
import { ACCESS_COOKIE, REFRESH_COOKIE, clearAuthCookies } from "@/lib/cookies";

export async function POST(request: Request) {
  const cookieStore = await cookies();
  const accessToken = cookieStore.get(ACCESS_COOKIE)?.value;
  const refreshToken = cookieStore.get(REFRESH_COOKIE)?.value;

  let allSessions = false;
  try {
    const parsed = (await request.json()) as { all_sessions?: boolean };
    allSessions = Boolean(parsed?.all_sessions);
  } catch {
    allSessions = false;
  }

  if (accessToken) {
    try {
      await fetch(`${getBackendBaseUrl()}/api/v1/auth/logout`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({
          refresh_token: refreshToken || null,
          all_sessions: allSessions,
        }),
        cache: "no-store",
      });
    } catch {
      // Clear local session cookies even if backend logout request fails.
    }
  }

  const response = NextResponse.json(
    { logged_out: true },
    { status: 200, headers: { "Cache-Control": "no-store" } },
  );
  clearAuthCookies(response);
  return response;
}
