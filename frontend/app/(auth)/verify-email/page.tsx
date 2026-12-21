"use client";

import * as React from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import type { z } from "zod";
import { resendVerificationSchema, verifyEmailSchema } from "@/lib/validators";
import { authService } from "@/services/auth";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert } from "@/components/ui/alert";

type VerifyValues = z.infer<typeof verifyEmailSchema>;
type ResendValues = z.infer<typeof resendVerificationSchema>;

function VerifyEmailForm() {
  const params = useSearchParams();
  const initialToken = params.get("token") || "";
  const [statusMessage, setStatusMessage] = React.useState<string | null>(null);
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null);
  const [resendMessage, setResendMessage] = React.useState<string | null>(null);

  const verifyForm = useForm<VerifyValues>({
    resolver: zodResolver(verifyEmailSchema),
    defaultValues: { token: initialToken },
  });

  const resendForm = useForm<ResendValues>({
    resolver: zodResolver(resendVerificationSchema),
    defaultValues: { email: "" },
  });

  const onVerify = async (values: VerifyValues) => {
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await authService.verifyEmail(values.token);
      setStatusMessage(res.message);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Verification failed.");
    }
  };

  const onResend = async (values: ResendValues) => {
    setErrorMessage(null);
    setResendMessage(null);
    try {
      const res = await authService.resendVerification(values.email);
      setResendMessage(res.message);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Unable to resend verification email.");
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Verify your email</CardTitle>
        <CardDescription>
          Submit the single-use verification token sent to your inbox.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {statusMessage ? <Alert variant="success">{statusMessage}</Alert> : null}
        {errorMessage ? <Alert variant="danger">{errorMessage}</Alert> : null}

        <form onSubmit={verifyForm.handleSubmit(onVerify)} className="space-y-3" noValidate>
          <div className="space-y-1.5">
            <Label htmlFor="token">Verification token</Label>
            <Input id="token" placeholder="Paste token from email" {...verifyForm.register("token")} />
            {verifyForm.formState.errors.token ? (
              <p className="text-xs text-[var(--danger)]">{verifyForm.formState.errors.token.message}</p>
            ) : null}
          </div>
          <Button type="submit" className="w-full" disabled={verifyForm.formState.isSubmitting}>
            {verifyForm.formState.isSubmitting ? "Verifying..." : "Verify email"}
          </Button>
        </form>

        <div className="border-t border-[var(--border)] pt-5">
          <p className="mb-3 text-xs font-semibold uppercase tracking-wider text-[var(--text-subtle)]">
            Need a new verification link?
          </p>
          {resendMessage ? <Alert variant="info" className="mb-3">{resendMessage}</Alert> : null}
          <form onSubmit={resendForm.handleSubmit(onResend)} className="space-y-3" noValidate>
            <div className="space-y-1.5">
              <Label htmlFor="resend-email">Email address</Label>
              <Input id="resend-email" type="email" {...resendForm.register("email")} />
            </div>
            <Button
              type="submit"
              variant="outline"
              className="w-full"
              disabled={resendForm.formState.isSubmitting}
            >
              {resendForm.formState.isSubmitting ? "Sending..." : "Resend verification email"}
            </Button>
          </form>
        </div>
      </CardContent>
      <CardFooter className="justify-center border-t border-[var(--border)] pt-4 text-sm">
        <Link href="/dashboard" className="font-medium text-[var(--primary)] hover:underline">
          Back to dashboard
        </Link>
      </CardFooter>
    </Card>
  );
}

export default function VerifyEmailPage() {
  return (
    <React.Suspense fallback={<Card><CardContent className="py-10 text-center text-sm">Loading...</CardContent></Card>}>
      <VerifyEmailForm />
    </React.Suspense>
  );
}
