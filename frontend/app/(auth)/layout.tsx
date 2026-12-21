import Link from "next/link";
import { ShieldCheck } from "lucide-react";

export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[var(--bg)] px-4 py-12">
      <div className="mb-8 flex items-center gap-2.5">
        <ShieldCheck className="h-7 w-7 text-[var(--primary)]" aria-hidden="true" />
        <Link href="/" className="text-xl font-semibold tracking-tight text-[var(--text)]">
          ScanSphere
        </Link>
      </div>
      <div className="w-full max-w-md">{children}</div>
      <p className="mt-8 text-center text-xs text-[var(--text-subtle)]">
        For authorized security testing only. Sessions use secure HttpOnly cookies.
      </p>
    </div>
  );
}
