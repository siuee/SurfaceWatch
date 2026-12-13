import type { ReactNode } from "react";
import type { Severity } from "../../lib/types";
import { cn, SEVERITY_STYLE } from "../../lib/utils";

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const s = SEVERITY_STYLE[severity];
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ring-1", s.bg, s.text, s.ring, className)}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.hex, boxShadow: `0 0 8px ${s.hex}` }} />
      {s.label}
    </span>
  );
}

export function Pill({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-1 rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-xs text-slate-300", className)}>
      {children}
    </span>
  );
}
