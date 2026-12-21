import Link from "next/link";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

export default function ForgotPasswordPage() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Password recovery</CardTitle>
        <CardDescription>Self-service password reset status.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <Alert variant="info">
          Self-service password reset endpoints (<code>/api/v1/auth/forgot-password</code> and{" "}
          <code>/api/v1/auth/reset-password</code>) are not yet enabled in the backend API. No
          reset email will be sent from this page.
        </Alert>
        <p className="text-sm text-[var(--text-subtle)]">
          If you are locked out, wait for the temporary lockout window to expire or contact your
          ScanSphere administrator.
        </p>
        <Button asChild className="w-full" variant="outline">
          <Link href="/login">Return to sign in</Link>
        </Button>
      </CardContent>
      <CardFooter className="justify-center border-t border-[var(--border)] pt-4 text-xs text-[var(--text-subtle)]">
        <Link href="/verify-email" className="hover:underline">
          Need to verify your email instead?
        </Link>
      </CardFooter>
    </Card>
  );
}
