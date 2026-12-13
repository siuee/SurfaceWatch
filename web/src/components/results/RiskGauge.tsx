import { animate, motion, useMotionValue, useTransform } from "motion/react";
import { useEffect, useState } from "react";
import { gradeColor } from "../../lib/utils";

/** Animated semicircle gauge for the 0-100 risk score with a glowing grade. */
export function RiskGauge({ score, grade }: { score: number; grade: string }) {
  const progress = useMotionValue(0);
  const [display, setDisplay] = useState(0);
  const dash = useTransform(progress, (v) => `${(v / 100) * 251.3} 251.3`);
  const color = gradeColor(grade);
  useEffect(() => {
    const controls = animate(progress, score, {
      duration: 1.6,
      ease: [0.16, 1, 0.3, 1],
      onUpdate: (v) => setDisplay(Math.round(v)),
    });
    return () => controls.stop();
  }, [score, progress]);
  return (
    <div className="relative mx-auto w-full max-w-[300px]" data-testid="risk-gauge">
      <svg viewBox="0 0 200 120" className="w-full overflow-visible">
        <defs>
          <linearGradient id="gauge" x1="0" x2="1">
            <stop offset="0%" stopColor="#34d399" />
            <stop offset="45%" stopColor="#fbbf24" />
            <stop offset="75%" stopColor="#fb923c" />
            <stop offset="100%" stopColor="#f43f5e" />
          </linearGradient>
          <filter id="gauge-glow"><feGaussianBlur stdDeviation="3" /></filter>
        </defs>
        <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="rgba(148,163,184,0.12)" strokeWidth="14" strokeLinecap="round" />
        <motion.path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="url(#gauge)" strokeWidth="14" strokeLinecap="round" style={{ strokeDasharray: dash }} filter="url(#gauge-glow)" opacity={0.5} />
        <motion.path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="url(#gauge)" strokeWidth="14" strokeLinecap="round" style={{ strokeDasharray: dash }} />
      </svg>
      <div className="absolute inset-x-0 bottom-0 flex flex-col items-center">
        <span className="text-5xl font-bold tabular-nums text-white">{display}</span>
        <span className="text-xs uppercase tracking-[0.25em] text-slate-500">risk / 100</span>
      </div>
      <motion.div
        initial={{ scale: 0, rotate: -30 }}
        animate={{ scale: 1, rotate: 0 }}
        transition={{ type: "spring", stiffness: 200, damping: 12, delay: 1.1 }}
        className="absolute -right-2 -top-2 flex h-16 w-16 items-center justify-center rounded-2xl border text-3xl font-black"
        style={{ color, borderColor: `${color}66`, background: `${color}1a`, boxShadow: `0 0 40px ${color}55` }}
        aria-label={`Grade ${grade}`}
      >
        {grade}
      </motion.div>
    </div>
  );
}
