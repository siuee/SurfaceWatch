import { motion } from "motion/react";
import { Check, CircleDot, Globe, LoaderCircle, Network, ShieldCheck, Sigma, SkipForward } from "lucide-react";
import type { ScanEvent } from "../../lib/types";
import { cn } from "../../lib/utils";

const PHASES = [
  { key: "scope", label: "Authorization & scope", icon: ShieldCheck },
  { key: "dns", label: "DNS intelligence", icon: Globe },
  { key: "subdomains", label: "Subdomain discovery", icon: Network },
  { key: "services", label: "Web, TLS & ports (pinned)", icon: CircleDot },
  { key: "risk", label: "Risk assessment", icon: Sigma },
];

export function phaseState(events: ScanEvent[], key: string): { status: "pending" | "active" | "done" | "skipped"; message?: string } {
  const related = events.filter((e) => e.type === "phase" && e.phase === key);
  const last = related[related.length - 1];
  if (!last) return { status: "pending" };
  if (last.status === "start") return { status: "active", message: last.message };
  if (last.status === "skipped") return { status: "skipped", message: last.message };
  return { status: "done", message: last.message };
}

export function PhaseTimeline({ events, failed }: { events: ScanEvent[]; failed?: boolean }) {
  return (
    <ol className="relative space-y-1">
      {PHASES.map((phase, i) => {
        const state = phaseState(events, phase.key);
        const Icon = phase.icon;
        return (
          <motion.li key={phase.key} initial={{ opacity: 0, x: -12 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: i * 0.08 }} className="relative flex gap-3 pb-4 last:pb-0">
            {i < PHASES.length - 1 && (
              <span className="absolute left-[15px] top-8 h-[calc(100%-24px)] w-px bg-white/10">
                <motion.span className="block w-px bg-gradient-to-b from-cyan-400 to-fuchsia-400" initial={{ height: 0 }} animate={{ height: state.status === "done" || state.status === "skipped" ? "100%" : 0 }} transition={{ duration: 0.6 }} />
              </span>
            )}
            <span
              className={cn(
                "relative z-10 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border transition-colors",
                state.status === "done" && "border-emerald-400/50 bg-emerald-400/15 text-emerald-300",
                state.status === "active" && "border-cyan-400/60 bg-cyan-400/15 text-cyan-200 shadow-[0_0_20px_rgba(34,211,238,0.5)]",
                state.status === "skipped" && "border-slate-600 bg-slate-800 text-slate-500",
                state.status === "pending" && (failed ? "border-rose-500/40 text-rose-400" : "border-white/10 text-slate-600"),
              )}
            >
              {state.status === "done" ? <Check className="h-4 w-4" /> : state.status === "active" ? <LoaderCircle className="h-4 w-4 animate-spin" /> : state.status === "skipped" ? <SkipForward className="h-3.5 w-3.5" /> : <Icon className="h-4 w-4" />}
            </span>
            <div className="min-w-0 pt-1">
              <p className={cn("text-sm font-medium", state.status === "pending" ? "text-slate-500" : "text-slate-100")}>{phase.label}</p>
              {state.message && <p className="truncate text-xs text-slate-400">{state.message}</p>}
            </div>
          </motion.li>
        );
      })}
    </ol>
  );
}
