import { motion } from "motion/react";
import { ArrowRight, FlaskConical } from "lucide-react";
import type { ScanSummary } from "../lib/types";
import { cn, gradeColor, timeAgo, totalFindings } from "../lib/utils";

export function StatusDot({ status }: { status: string }) {
  const color =
    status === "completed" ? "bg-emerald-400" : status === "running" || status === "queued" ? "bg-cyan-400 animate-pulse" : "bg-rose-400";
  return <span className={cn("inline-block h-2 w-2 rounded-full", color)} />;
}

export function ScanCard({ scan, index = 0, selected, onSelect }: { scan: ScanSummary; index?: number; selected?: boolean; onSelect?: () => void }) {
  const color = gradeColor(scan.grade);
  return (
    <motion.a
      href={`#/scan/${scan.id}`}
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: index * 0.05 }}
      whileHover={{ y: -4 }}
      onClick={(e) => {
        if (onSelect) {
          e.preventDefault();
          onSelect();
        }
      }}
      className={cn(
        "group glass relative flex items-center gap-4 rounded-2xl p-4 transition-colors hover:border-cyan-400/30",
        selected && "border-cyan-400/60 shadow-[0_0_30px_-8px_rgba(34,211,238,0.6)]",
      )}
      data-testid="scan-card"
    >
      <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border text-xl font-black" style={{ color, borderColor: `${color}55`, background: `${color}14` }}>
        {scan.grade ?? "–"}
      </span>
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-2 truncate font-mono text-sm text-white">
          {scan.lab && <FlaskConical className="h-3.5 w-3.5 text-fuchsia-300" />}
          {scan.target}
        </span>
        <span className="mt-0.5 flex items-center gap-2 text-xs text-slate-500">
          <StatusDot status={scan.status} /> {scan.status} · {timeAgo(scan.started_at)}
          {scan.status === "completed" && <> · {totalFindings(scan.counts)} findings · {scan.asset_count} assets</>}
        </span>
      </span>
      {scan.risk_score != null && <span className="font-mono text-sm tabular-nums text-slate-300">{scan.risk_score}</span>}
      <ArrowRight className="h-4 w-4 text-slate-600 transition group-hover:translate-x-1 group-hover:text-cyan-300" />
    </motion.a>
  );
}
