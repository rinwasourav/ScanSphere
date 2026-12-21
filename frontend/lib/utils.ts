import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Role } from "@/types/api";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatShortDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
  }).format(date);
}

export function roleLabel(role: Role | string): string {
  switch (role) {
    case "super_admin":
      return "Super Admin";
    case "org_admin":
      return "Org Admin";
    case "security_analyst":
      return "Security Analyst";
    case "viewer":
      return "Viewer";
    default:
      return role;
  }
}

export function canWrite(role: Role | undefined): boolean {
  return role === "super_admin" || role === "org_admin" || role === "security_analyst";
}

export function canAdmin(role: Role | undefined): boolean {
  return role === "super_admin" || role === "org_admin";
}
