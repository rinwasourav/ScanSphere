import { proxyAuthenticatedRequest } from "@/lib/bff";

export async function GET(request: Request) {
  return proxyAuthenticatedRequest(request, ["auth", "me"], "");
}
