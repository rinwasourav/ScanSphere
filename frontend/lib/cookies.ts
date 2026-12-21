import type { NextResponse } from "next/server";

export const ACCESS_COOKIE = "ss_access";
export const REFRESH_COOKIE = "ss_refresh";

const REFRESH_MAX_AGE_SECONDS = 14 * 24 * 60 * 60;

export function isCookieSecure(): boolean {
  if (process.env.SCANSPHERE_COOKIE_SECURE === "true") return true;
  if (process.env.SCANSPHERE_COOKIE_SECURE === "false") return false;
  return process.env.NODE_ENV === "production";
}

export function setAuthCookies(
  response: NextResponse,
  accessToken: string,
  refreshToken: string,
  expiresInSeconds: number,
): void {
  const secure = isCookieSecure();
  response.cookies.set(ACCESS_COOKIE, accessToken, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: Math.max(60, expiresInSeconds),
  });
  response.cookies.set(REFRESH_COOKIE, refreshToken, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: REFRESH_MAX_AGE_SECONDS,
  });
}

export function clearAuthCookies(response: NextResponse): void {
  const secure = isCookieSecure();
  response.cookies.set(ACCESS_COOKIE, "", {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(REFRESH_COOKIE, "", {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: 0,
  });
}
