import { AnimatePresence, motion } from "motion/react";
import { ArrowDownRight, ArrowUpRight, GitCompare, History, Minus } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { ScanCard } from "../components/ScanCard";
import { GlowCard } from "../components/ui/GlowCard";
import { SeverityBadge } from "../components/ui/Badge";
import { useToast } from "../components/ui/Toaster";
import { api, ApiError } from "../lib/api";
import { navigate } from "../lib/router";
import type { ScanDiff, ScanSummary } from "../lib/types";

function Sparkline({ scans }: { scans: ScanSummary[] }) {
  const points = scans.filter((s) => s.risk_score != null).slice().reverse();
  if (points.length < 2) return null;
  const w = 160;
  const h = 40;
  const d = points.map((s, i) => `${i === 0 ? "M" : "L"}${(i / (points.length - 1)) * w},${h - ((s.risk_score ?? 0) / 100) * h}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-10 w-40" aria-label="Risk trend">
      <motion.path d={d} fill="none" stroke="url(#spark)" strokeWidth={2} initial={{ pathLength: 0 }} animate={{ pathLength: 1 }} transition={{ duration: 1.2 }} />
      <defs><linearGradient id="spark"><stop offset="0" stopColor="#22d3ee" /><stop offset="1" stopColor="#f472b6" /></linearGradient></defs>
    </svg>
  );
}

export function HistoryPage() {
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [compareMode, setCompareMode] = useState(false);
  const toast = useToast();

  useEffect(() => {
    api.list().then(setScans).catch((e: ApiError) => {
      toast("error", e.message);
      setScans([]);
    });
  }, [toast]);

  const byTarget = useMemo(() => {
    const groups = new Map<string, ScanSummary[]>();
    (scans ?? []).forEach((s) => groups.set(s.target, [...(groups.get(s.target) ?? []), s]));
    return [...groups.entries()];
  }, [scans]);

  const toggle = (scan: ScanSummary) => {
    setSelected((prev) => {
      if (prev.includes(scan.id)) return prev.filter((x) => x !== scan.id);
      const chosen = (scans ?? []).filter((s) => prev.includes(s.id));
      if (chosen.length && chosen[0].target !== scan.target) {
        toast("error", "Pick two scans of the same target to compare.");
        return prev;
      }
      return [...prev, scan.id].slice(-2);
    });
  };

  const compare = () => {
    const chosen = (scans ?? []).filter((s) => selected.includes(s.id)).sort((a, b) => a.started_at.localeCompare(b.started_at));
    if (chosen.length === 2) navigate(`/compare/${chosen[0].id}/${chosen[1].id}`);
  };

  return (
    <div className="mx-auto max-w-6xl px-4 pb-24 pt-10 sm:px-6">
      <div className="mb-8 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="flex items-center gap-3 text-3xl font-bold text-white"><History className="h-7 w-7 text-cyan-300" /> Scan history</h1>
          <p className="mt-1 text-sm text-slate-400">Track how each target's risk changes over time, and compare any two scans.</p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => { setCompareMode(!compareMode); setSelected([]); }} className="inline-flex items-center gap-2 rounded-lg border border-white/10 px-3 py-2 text-sm text-slate-200 hover:border-cyan-400/40">
            <GitCompare className="h-4 w-4" /> {compareMode ? "Cancel" : "Compare scans"}
          </button>
          <AnimatePresence>
            {compareMode && selected.length === 2 && (
              <motion.button initial={{ opacity: 0, scale: 0.9 }} animate={{ opacity: 1, scale: 1 }} exit={{ opacity: 0 }} onClick={compare} className="rounded-lg bg-cyan-500 px-3 py-2 text-sm font-semibold text-ink-950">
                Compare 2 →
              </motion.button>
            )}
          </AnimatePresence>
        </div>
      </div>
      {scans === null && <div className="h-40 animate-pulse rounded-2xl bg-white/[0.03]" />}
      {scans?.length === 0 && <p className="rounded-2xl border border-dashed border-white/10 p-12 text-center text-slate-500">No scans yet. <a href="#/" className="text-cyan-300">Start one →</a></p>}
      <div className="space-y-8">
        {byTarget.map(([target, list]) => (
          <section key={target}>
            <div className="mb-3 flex items-center justify-between">
              <h2 className="font-mono text-lg text-white">{target} <span className="text-sm text-slate-500">· {list.length} scan(s)</span></h2>
              <Sparkline scans={list} />
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              {list.map((s, i) => (
                <ScanCard key={s.id} scan={s} index={i} selected={selected.includes(s.id)} onSelect={compareMode ? () => toggle(s) : undefined} />
              ))}
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}

export function ComparePage({ base, compare }: { base: string; compare: string }) {
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.diff(base, compare).then(setDiff).catch((e: ApiError) => setError(e.message));
  }, [base, compare]);
  if (error) return <p className="py-24 text-center text-rose-300">{error}</p>;
  if (!diff) return <div className="flex h-[50vh] items-center justify-center"><span className="h-10 w-10 animate-spin rounded-full border-2 border-cyan-400 border-t-transparent" /></div>;
  const Trend = diff.score_change > 0 ? ArrowUpRight : diff.score_change < 0 ? ArrowDownRight : Minus;
  const trendColor = diff.score_change > 0 ? "text-rose-300" : diff.score_change < 0 ? "text-emerald-300" : "text-slate-300";
  return (
    <div className="mx-auto max-w-5xl px-4 pb-24 pt-10 sm:px-6" data-testid="compare">
      <h1 className="text-3xl font-bold text-white">What changed on <span className="font-mono text-gradient">{diff.target}</span></h1>
      <p className="mt-1 text-sm text-slate-500"><a className="hover:text-cyan-300" href={`#/scan/${diff.base}`}>{diff.base.slice(0, 8)}</a> → <a className="hover:text-cyan-300" href={`#/scan/${diff.compare}`}>{diff.compare.slice(0, 8)}</a></p>
      <div className="mt-6 grid gap-4 sm:grid-cols-4">
        {[
          { label: "Risk change", value: `${diff.score_change > 0 ? "+" : ""}${diff.score_change}`, extra: <Trend className={`h-5 w-5 ${trendColor}`} /> },
          { label: "New findings", value: diff.new_findings.length },
          { label: "Resolved", value: diff.resolved_findings.length },
          { label: "Unchanged", value: diff.unchanged_findings },
        ].map((s, i) => (
          <GlowCard key={s.label} delay={i * 0.05} className="p-4">
            <p className="text-xs text-slate-500">{s.label}</p>
            <p className="mt-1 flex items-center gap-2 text-2xl font-bold text-white">{s.value}{s.extra}</p>
          </GlowCard>
        ))}
      </div>
      <div className="mt-6 grid gap-6 md:grid-cols-2">
        {([["New or regressed", diff.new_findings, "rgba(244,63,94,0.14)"], ["Resolved", diff.resolved_findings, "rgba(52,211,153,0.14)"]] as const).map(([title, items, glow]) => (
          <GlowCard key={title} glow={glow} className="p-5">
            <h2 className="mb-3 font-semibold text-white">{title} ({items.length})</h2>
            <ul className="space-y-2">
              {items.map((f) => (
                <li key={f.id} className="flex items-center gap-2 text-sm"><SeverityBadge severity={f.severity} /> <span className="truncate text-slate-200">{f.title}</span></li>
              ))}
              {items.length === 0 && <li className="text-sm text-slate-500">Nothing here.</li>}
            </ul>
          </GlowCard>
        ))}
      </div>
      {(diff.new_assets.length > 0 || diff.removed_assets.length > 0) && (
        <GlowCard className="mt-6 p-5">
          <p className="text-sm text-slate-300">New assets: {diff.new_assets.join(", ") || "none"} · Removed: {diff.removed_assets.join(", ") || "none"}</p>
        </GlowCard>
      )}
    </div>
  );
}
