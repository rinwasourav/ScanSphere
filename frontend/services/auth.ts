import { apiFetch } from "@/lib/api-client";
import type { User, UserMe } from "@/types/api";

export interface RegisterPayload {
  email: string;
  password: string;
  full_name: string;
  organization_name: string;
}

export const authService = {
  async login(email: string, password: string): Promise<{ authenticated: boolean; expires_in: number }> {
    return apiFetch("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
  },

  async register(payload: RegisterPayload): Promise<User> {
    return apiFetch("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },

  async verifyEmail(token: string): Promise<{ message: string }> {
    return apiFetch("/api/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
  },

  async resendVerification(email: string): Promise<{ message: string }> {
    return apiFetch("/api/auth/resend-verification", {
      method: "POST",
      body: JSON.stringify({ email }),
    });
  },

  async logout(allSessions = false): Promise<{ logged_out: boolean }> {
    return apiFetch("/api/auth/logout", {
      method: "POST",
      body: JSON.stringify({ all_sessions: allSessions }),
    });
  },

  async me(): Promise<UserMe> {
    return apiFetch("/api/auth/me");
  },
};
