import { motion } from "motion/react";
import { SEVERITIES, type Severity } from "../../lib/types";
import { SEVERITY_STYLE } from "../../lib/utils";

export function SeverityBars({
  counts,
  active,
  onSelect,
}: {
  counts: Partial<Record<Severity, number>>;
  active?: Severity | null;
  onSelect?: (s: Severity | null) => void;
}) {
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s] ?? 0));
  return (
    <div className="space-y-2.5" role="list" aria-label="Findings by severity">
      {SEVERITIES.map((s, i) => {
        const n = counts[s] ?? 0;
        const style = SEVERITY_STYLE[s];
        return (
          <button
            key={s}
            role="listitem"
            onClick={() => onSelect?.(active === s ? null : s)}
            className={`group flex w-full items-center gap-3 rounded-lg px-1 py-0.5 text-left transition ${active && active !== s ? "opacity-40" : ""}`}
          >
            <span className={`w-16 text-xs font-semibold uppercase ${style.text}`}>{style.label}</span>
            <span className="relative h-2.5 flex-1 overflow-hidden rounded-full bg-white/5">
              <motion.span
                className="absolute inset-y-0 left-0 rounded-full"
                style={{ background: `linear-gradient(90deg, ${style.hex}88, ${style.hex})`, boxShadow: `0 0 12px ${style.hex}aa` }}
                initial={{ width: 0 }}
                animate={{ width: `${(n / max) * 100}%` }}
                transition={{ duration: 1, delay: 0.2 + i * 0.08, ease: [0.22, 1, 0.36, 1] }}
              />
            </span>
            <span className="w-6 text-right font-mono text-sm tabular-nums text-slate-200">{n}</span>
          </button>
        );
      })}
    </div>
  );
}
