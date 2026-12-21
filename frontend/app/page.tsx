import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { ACCESS_COOKIE, REFRESH_COOKIE } from "@/lib/cookies";

export default async function HomePage() {
  const store = await cookies();
  const hasSession = Boolean(
    store.get(ACCESS_COOKIE)?.value || store.get(REFRESH_COOKIE)?.value,
  );
  redirect(hasSession ? "/dashboard" : "/login");
}
