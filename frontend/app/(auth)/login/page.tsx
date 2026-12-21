"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import type { z } from "zod";
import { loginSchema } from "@/lib/validators";
import { authService } from "@/services/auth";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert } from "@/components/ui/alert";

type LoginValues = z.infer<typeof loginSchema>;

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [serverError, setServerError] = React.useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<LoginValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: "", password: "" },
  });

  const onSubmit = async (values: LoginValues) => {
    setServerError(null);
    try {
      await authService.login(values.email, values.password);
      const nextPath = searchParams.get("next");
      const safeNext = nextPath && nextPath.startsWith("/") && !nextPath.startsWith("//") ? nextPath : "/dashboard";
      router.replace(safeNext);
    } catch (err) {
      setServerError(err instanceof Error ? err.message : "Sign in failed.");
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Sign in to ScanSphere</CardTitle>
        <CardDescription>Access your organization&apos;s security assessments.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4" noValidate>
          {serverError ? <Alert variant="danger">{serverError}</Alert> : null}

          <div className="space-y-1.5">
            <Label htmlFor="email">Email address</Label>
            <Input
              id="email"
              type="email"
              autoComplete="email"
              placeholder="analyst@company.com"
              {...register("email")}
            />
            {errors.email ? (
              <p className="text-xs text-[var(--danger)]">{errors.email.message}</p>
            ) : null}
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <Label htmlFor="password">Password</Label>
              <Link href="/forgot-password" className="text-xs text-[var(--primary)] hover:underline">
                Forgot password?
              </Link>
            </div>
            <Input
              id="password"
              type="password"
              autoComplete="current-password"
              {...register("password")}
            />
            {errors.password ? (
              <p className="text-xs text-[var(--danger)]">{errors.password.message}</p>
            ) : null}
          </div>

          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting ? "Signing in..." : "Sign in"}
          </Button>
        </form>
      </CardContent>
      <CardFooter className="flex-col gap-2 border-t border-[var(--border)] pt-4 text-sm text-[var(--text-subtle)]">
        <span>
          New to ScanSphere?{" "}
          <Link href="/register" className="font-medium text-[var(--primary)] hover:underline">
            Create an account
          </Link>
        </span>
        <Link href="/verify-email" className="text-xs text-[var(--text-subtle)] hover:text-[var(--primary)] hover:underline">
          Verify email
        </Link>
      </CardFooter>
    </Card>
  );
}

export default function LoginPage() {
  return (
    <React.Suspense fallback={<Card><CardContent className="py-10 text-center text-sm text-[var(--text-subtle)]">Loading...</CardContent></Card>}>
      <LoginForm />
    </React.Suspense>
  );
}
