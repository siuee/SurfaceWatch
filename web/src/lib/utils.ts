import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Severity } from "./types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const SEVERITY_STYLE: Record<Severity, { text: string; bg: string; ring: string; hex: string; label: string }> = {
  critical: { text: "text-rose-300", bg: "bg-rose-500/15", ring: "ring-rose-500/40", hex: "#f43f5e", label: "Critical" },
  high: { text: "text-orange-300", bg: "bg-orange-500/15", ring: "ring-orange-500/40", hex: "#f97316", label: "High" },
  medium: { text: "text-amber-200", bg: "bg-amber-400/15", ring: "ring-amber-400/40", hex: "#fbbf24", label: "Medium" },
  low: { text: "text-sky-300", bg: "bg-sky-400/15", ring: "ring-sky-400/40", hex: "#38bdf8", label: "Low" },
  info: { text: "text-slate-300", bg: "bg-slate-400/10", ring: "ring-slate-400/30", hex: "#94a3b8", label: "Info" },
};

export const GRADE_COLOR: Record<string, string> = {
  A: "#34d399",
  B: "#a3e635",
  C: "#fbbf24",
  D: "#fb923c",
  F: "#f43f5e",
};

export function gradeColor(grade?: string | null): string {
  return (grade && GRADE_COLOR[grade]) || "#94a3b8";
}

/** Strict-but-friendly client-side check; the server is the real authority. */
export function validateDomain(raw: string): string | null {
  const value = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!value) return "Enter a domain you own or are authorized to assess.";
  if (value === "localhost") return null;
  if (/^[a-z]+:\/\//.test(value) || value.includes("/")) return "Enter a domain name, not a URL.";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value) || value.includes(":")) return "IP addresses and ports are not accepted.";
  if (value.length > 253) return "Domain is too long.";
  const labels = value.split(".");
  if (labels.length < 2) return "Enter a fully qualified domain such as example.com.";
  if (!labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return "That does not look like a valid domain.";
  return null;
}

export function timeAgo(iso?: string | null, now: number = Date.now()): string {
  if (!iso) return "-";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "-";
  const seconds = Math.max(0, Math.round((now - then) / 1000));
  if (seconds < 45) return "just now";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function totalFindings(counts: Partial<Record<Severity, number>>): number {
  return Object.values(counts).reduce((sum, n) => sum + (n ?? 0), 0);
}
