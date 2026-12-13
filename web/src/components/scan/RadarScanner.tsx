import { AnimatePresence, motion } from "motion/react";
import { useMemo } from "react";
import type { ScanEvent } from "../../lib/types";
import { SEVERITY_STYLE } from "../../lib/utils";

function hash(text: string): number {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619);
  return h >>> 0;
}

/** A sweeping radar. Discovered assets and findings appear as glowing blips. */
export function RadarScanner({ events, active, target }: { events: ScanEvent[]; active: boolean; target: string }) {
  const blips = useMemo(() => {
    return events
      .filter((e) => e.type === "finding" || e.type === "asset" || e.type === "service")
      .slice(-40)
      .map((e, i) => {
        const key = `${e.type}-${e.title ?? e.host ?? e.url}-${i}`;
        const h = hash(key);
        const angle = (h % 360) * (Math.PI / 180);
        const radius = e.type === "finding" ? 0.35 + ((h >> 8) % 55) / 100 : 0.25 + ((h >> 8) % 40) / 100;
        const color = e.type === "finding" && e.severity ? SEVERITY_STYLE[e.severity].hex : e.type === "asset" ? "#22d3ee" : "#a78bfa";
        return { key, x: 50 + Math.cos(angle) * radius * 46, y: 50 + Math.sin(angle) * radius * 46, color, size: e.severity === "critical" ? 3.2 : 2.2 };
      });
  }, [events]);

  return (
    <div className="relative mx-auto aspect-square w-full max-w-[420px]">
      <svg viewBox="0 0 100 100" className="absolute inset-0 h-full w-full" role="img" aria-label={`Radar scanning ${target}`}>
        <defs>
          <radialGradient id="radar-bg" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="rgba(34,211,238,0.10)" />
            <stop offset="100%" stopColor="rgba(8,10,20,0.0)" />
          </radialGradient>
          <filter id="glow"><feGaussianBlur stdDeviation="1.2" result="b" /><feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
        </defs>
        <circle cx="50" cy="50" r="48" fill="url(#radar-bg)" stroke="rgba(34,211,238,0.35)" strokeWidth="0.4" />
        {[12, 24, 36].map((r) => (
          <circle key={r} cx="50" cy="50" r={r} fill="none" stroke="rgba(148,163,184,0.15)" strokeWidth="0.3" strokeDasharray="1 1.5" />
        ))}
        <line x1="2" y1="50" x2="98" y2="50" stroke="rgba(148,163,184,0.12)" strokeWidth="0.3" />
        <line x1="50" y1="2" x2="50" y2="98" stroke="rgba(148,163,184,0.12)" strokeWidth="0.3" />
        <AnimatePresence>
          {blips.map((b) => (
            <motion.g key={b.key} initial={{ opacity: 0, scale: 0 }} animate={{ opacity: 1, scale: 1 }} transition={{ type: "spring", stiffness: 260, damping: 14 }} style={{ originX: `${b.x}px`, originY: `${b.y}px` }}>
              <circle cx={b.x} cy={b.y} r={b.size * 2.2} fill={b.color} opacity={0.15}>
                <animate attributeName="r" values={`${b.size};${b.size * 3};${b.size}`} dur="2.4s" repeatCount="indefinite" />
              </circle>
              <circle cx={b.x} cy={b.y} r={b.size / 1.6} fill={b.color} filter="url(#glow)" />
            </motion.g>
          ))}
        </AnimatePresence>
        <circle cx="50" cy="50" r="2.2" fill="#22d3ee" filter="url(#glow)" />
      </svg>
      {active && (
        <div className="absolute inset-[2%] animate-sweep rounded-full bg-[conic-gradient(from_0deg,rgba(34,211,238,0.45),rgba(34,211,238,0.0)_22%,transparent_100%)] [mask-image:radial-gradient(circle,black_68%,transparent_70%)]" />
      )}
      <div className="pointer-events-none absolute inset-x-0 bottom-3 text-center font-mono text-[11px] uppercase tracking-[0.3em] text-cyan-300/70">
        {active ? "sweeping" : "scan complete"}
      </div>
    </div>
  );
}
