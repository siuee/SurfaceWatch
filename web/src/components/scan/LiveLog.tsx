import { AnimatePresence, motion } from "motion/react";
import { Terminal } from "lucide-react";
import { useEffect, useRef } from "react";
import type { ScanEvent } from "../../lib/types";
import { SEVERITY_STYLE } from "../../lib/utils";

function describe(e: ScanEvent): { text: string; color: string } | null {
  switch (e.type) {
    case "phase":
      return e.status === "start" ? { text: `» ${e.message}`, color: "#67e8f9" } : { text: `✔ ${e.message}`, color: "#6ee7b7" };
    case "finding":
      return { text: `! [${(e.severity ?? "info").toUpperCase()}] ${e.title} — ${e.asset}`, color: SEVERITY_STYLE[e.severity ?? "info"].hex };
    case "asset":
      return { text: `+ discovered ${e.host}${e.authorized === false ? " (inventory only)" : ""}`, color: "#22d3ee" };
    case "service":
      return { text: `~ ${e.url} → ${String(e.status)}${e.server ? ` (${e.server})` : ""}`, color: "#a78bfa" };
    case "tls":
      return { text: `🔒 ${e.host}:${String(e.port)} ${String(e.protocol)} issuer=${String(e.issuer)} expires in ${String(e.days_remaining)}d`, color: "#f0abfc" };
    case "ports":
      return { text: `⌁ ${e.host} open ports: ${(e.open as number[]).join(", ") || "none"}`, color: "#fcd34d" };
    case "log":
      return { text: `? ${e.message}`, color: "#fbbf24" };
    case "done":
      return { text: e.status === "completed" ? `■ scan completed — grade ${e.grade} (${e.risk_score}/100)` : `■ scan ${e.status}${e.error ? `: ${e.error}` : ""}`, color: e.status === "completed" ? "#34d399" : "#fb7185" };
    default:
      return null;
  }
}

export function LiveLog({ events, active }: { events: ScanEvent[]; active: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollTo?.({ top: ref.current.scrollHeight, behavior: "smooth" });
  }, [events.length]);
  const lines = events.map((e, i) => ({ i, t: e.t, ...describe(e) })).filter((l) => l.text);
  return (
    <div className="glass overflow-hidden rounded-2xl">
      <div className="flex items-center gap-2 border-b border-white/5 px-4 py-2.5 text-xs text-slate-400">
        <span className="flex gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full bg-rose-500/70" />
          <span className="h-2.5 w-2.5 rounded-full bg-amber-400/70" />
          <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/70" />
        </span>
        <Terminal className="ml-2 h-3.5 w-3.5" /> live event stream
      </div>
      <div ref={ref} className="scrollbar-thin h-64 overflow-y-auto p-4 font-mono text-[12px] leading-relaxed" data-testid="live-log">
        <AnimatePresence initial={false}>
          {lines.map((l) => (
            <motion.div key={l.i} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} className="flex gap-3">
              <span className="w-12 shrink-0 text-right text-slate-600">{typeof l.t === "number" ? `${l.t.toFixed(1)}s` : ""}</span>
              <span style={{ color: l.color }} className="break-all">{l.text}</span>
            </motion.div>
          ))}
        </AnimatePresence>
        {active && <span className="ml-[60px] inline-block h-3.5 w-2 animate-blink bg-cyan-300 align-middle" />}
      </div>
    </div>
  );
}
