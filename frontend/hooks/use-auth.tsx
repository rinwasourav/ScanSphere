"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { authService } from "@/services/auth";
import { ApiError } from "@/lib/api-client";
import type { MembershipSummary, UserMe } from "@/types/api";

interface AuthContextValue {
  user: UserMe | null;
  activeOrg: MembershipSummary | null;
  setActiveOrgId: (orgId: string) => void;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  logout: (allSessions?: boolean) => Promise<void>;
}

const AuthContext = React.createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [user, setUser] = React.useState<UserMe | null>(null);
  const [activeOrgId, setActiveOrgIdState] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const refresh = React.useCallback(async () => {
    try {
      setError(null);
      const me = await authService.me();
      setUser(me);
      setActiveOrgIdState((prev) => {
        if (prev && me.memberships.some((m) => m.organization_id === prev)) return prev;
        return me.memberships[0]?.organization_id ?? "";
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        router.replace("/login");
        return;
      }
      setError(err instanceof Error ? err.message : "Failed to load account.");
    } finally {
      setLoading(false);
    }
  }, [router]);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      void refresh();
    }, 0);
    return () => window.clearTimeout(id);
  }, [refresh]);

  const logout = React.useCallback(
    async (allSessions = false) => {
      try {
        await authService.logout(allSessions);
      } finally {
        setUser(null);
        router.replace("/login");
      }
    },
    [router],
  );

  const activeOrg =
    user?.memberships.find((m) => m.organization_id === activeOrgId) ??
    user?.memberships[0] ??
    null;

  return (
    <AuthContext.Provider
      value={{
        user,
        activeOrg,
        setActiveOrgId: setActiveOrgIdState,
        loading,
        error,
        refresh,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = React.useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
