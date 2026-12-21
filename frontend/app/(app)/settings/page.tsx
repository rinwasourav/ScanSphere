"use client";

import * as React from "react";
import Link from "next/link";
import { LogOut, Moon, Shield, Sun, UserCheck } from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { useTheme } from "@/hooks/use-theme";
import { formatDate, roleLabel } from "@/lib/utils";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { PageHeader } from "@/components/shared/badges";

export default function SettingsPage() {
  const { user, activeOrg, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [signingOutAll, setSigningOutAll] = React.useState(false);

  const handleLogoutAll = async () => {
    if (!window.confirm("Sign out of all active devices and revoke all refresh tokens?")) return;
    setSigningOutAll(true);
    try {
      await logout(true);
    } finally {
      setSigningOutAll(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Manage your account profile, appearance, active sessions, and security controls."
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <UserCheck className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              Account Profile
            </CardTitle>
            <CardDescription>Identity details loaded from the ScanSphere backend.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <dl className="space-y-2.5">
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--text-subtle)]">Full name</dt>
                <dd className="font-medium text-[var(--text)]">{user?.full_name ?? "—"}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--text-subtle)]">Email</dt>
                <dd className="text-[var(--text)]">{user?.email ?? "—"}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--text-subtle)]">Email verification</dt>
                <dd>
                  {user?.email_verified ? (
                    <Badge variant="success">Verified</Badge>
                  ) : (
                    <Link href="/verify-email">
                      <Badge variant="warning">Pending verification</Badge>
                    </Link>
                  )}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--text-subtle)]">Active organization role</dt>
                <dd className="text-[var(--text)]">
                  {activeOrg ? roleLabel(activeOrg.role) : "—"}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-[var(--text-subtle)]">Last login</dt>
                <dd className="text-[var(--text-subtle)]">{formatDate(user?.last_login_at)}</dd>
              </div>
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              {theme === "dark" ? (
                <Moon className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              ) : (
                <Sun className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              )}
              Appearance
            </CardTitle>
            <CardDescription>
              Light theme is the default; switch to dark theme anytime.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-[var(--text)]">
                Current theme: {theme === "dark" ? "Dark" : "Light"}
              </p>
              <p className="text-xs text-[var(--text-subtle)]">
                Saved locally in your browser preferences (no sensitive data stored).
              </p>
            </div>
            <Button variant="outline" size="sm" onClick={toggleTheme}>
              {theme === "dark" ? "Switch to light" : "Switch to dark"}
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Shield className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              Multi-Factor Authentication (MFA)
            </CardTitle>
            <CardDescription>TOTP authenticator protection for platform accounts.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <Alert variant="info">
              <strong>Planned — backend endpoints not yet available.</strong> ScanSphere does not
              expose <code>/api/v1/auth/mfa/*</code> yet, so MFA enrollment is intentionally
              disabled rather than simulated.
            </Alert>
            <Button variant="outline" size="sm" disabled>
              Configure TOTP Authenticator (Coming soon)
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <LogOut className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              Sessions & Token Security
            </CardTitle>
            <CardDescription>
              Authentication uses HttpOnly cookies through the Next.js server proxy; tokens are
              never exposed to browser JavaScript or localStorage.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => void logout(false)}>
              Sign out this device
            </Button>
            <Button
              variant="destructive"
              size="sm"
              onClick={() => void handleLogoutAll()}
              disabled={signingOutAll}
            >
              {signingOutAll ? "Revoking..." : "Sign out of all devices"}
            </Button>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
