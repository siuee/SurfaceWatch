import { AnimatePresence, motion } from "motion/react";
import { Activity, Boxes, Download, FileDown, Globe, Lock, Network, RotateCw, Server, ShieldAlert, Trash2, TriangleAlert, Waypoints } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { AssetGraph } from "../components/results/AssetGraph";
import { FindingsList } from "../components/results/FindingsList";
import { DnsPanel, InventoryPanel, PortsPanel, SectionTitle, ServicesTable, TechStack, TlsPanel } from "../components/results/Panels";
import { RiskGauge } from "../components/results/RiskGauge";
import { SeverityBars } from "../components/results/SeverityBars";
import { LiveLog } from "../components/scan/LiveLog";
import { PhaseTimeline } from "../components/scan/PhaseTimeline";
import { RadarScanner } from "../components/scan/RadarScanner";
import { StatusDot } from "../components/ScanCard";
import { GlowCard } from "../components/ui/GlowCard";
import { NumberTicker } from "../components/ui/NumberTicker";
import { useToast } from "../components/ui/Toaster";
import { api, ApiError, subscribe } from "../lib/api";
import { navigate } from "../lib/router";
import type { ScanEvent, ScanResult, Severity } from "../lib/types";
import { totalFindings } from "../lib/utils";

export function ScanPage({ id }: { id: string }) {
  const toast = useToast();
  const [result, setResult] = useState<ScanResult | null>(null);
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [severity, setSeverity] = useState<Severity | null>(null);

  const load = useCallback(async () => {
    try {
      const data = await api.get(id);
      setResult(data);
      if (data.events?.length) setEvents(data.events);
      return data;
    } catch (err) {
      setError((err as ApiError).message);
      return null;
    }
  }, [id]);

  useEffect(() => {
    let unsubscribe: (() => void) | undefined;
    let cancelled = false;
    setResult(null);
    setEvents([]);
    setError(null);
    load().then((data) => {
      if (cancelled || !data) return;
      if (data.status === "queued" || data.status === "running") {
        unsubscribe = subscribe(
          id,
          (event) => {
            setEvents((prev) => [...prev, event]);
            if (event.type === "done") load();
          },
          () => setTimeout(() => !cancelled && load(), 1500),
        );
      }
    });
    return () => {
      cancelled = true;
      unsubscribe?.();
    };
  }, [id, load]);

  const rescan = async () => {
    if (!result) return;
    try {
      const scan = await api.start(result.target, result.options, true);
      navigate(`/scan/${scan.id}`);
    } catch (err) {
      const e = err as ApiError;
      if (e.scanId) navigate(`/scan/${e.scanId}`);
      else toast("error", e.message);
    }
  };

  const remove = async () => {
    if (!result) return;
    try {
      await api.remove(result.id);
      toast("success", "Scan deleted.");
      navigate("/history");
    } catch (err) {
      toast("error", (err as ApiError).message);
    }
  };

  if (error) {
    return (
      <div className="mx-auto max-w-xl px-4 py-24 text-center">
        <ShieldAlert className="mx-auto mb-4 h-10 w-10 text-rose-400" />
        <p className="text-lg text-white">{error}</p>
        <a href="#/" className="mt-4 inline-block text-cyan-300 hover:underline">Back to start</a>
      </div>
    );
  }
  if (!result) {
    return <div className="flex h-[60vh] items-center justify-center"><span className="h-10 w-10 animate-spin rounded-full border-2 border-cyan-400 border-t-transparent" /></div>;
  }

  const running = result.status === "queued" || result.status === "running";
  const failed = result.status === "failed" || result.status === "cancelled";
  const live = events.length > 0 ? events : result.events;

  return (
    <div className="mx-auto max-w-6xl px-4 pb-24 pt-10 sm:px-6">
      <motion.header initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="mb-8 flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <p className="flex items-center gap-2 text-xs uppercase tracking-[0.2em] text-slate-500"><StatusDot status={result.status} /> {result.status} scan</p>
          <h1 className="mt-1 font-mono text-3xl font-bold text-white sm:text-4xl" data-testid="scan-target">{result.target}</h1>
          <p className="mt-1 text-xs text-slate-500">started {new Date(result.started_at).toLocaleString()} · id {result.id.slice(0, 8)}</p>
        </div>
        {!running && (
          <div className="flex flex-wrap gap-2">
            {result.status === "completed" && (["html", "md", "json"] as const).map((fmt) => (
              <a key={fmt} href={api.reportUrl(result.id, fmt, true)} className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 transition hover:border-cyan-400/40 hover:text-cyan-200">
                {fmt === "html" ? <FileDown className="h-4 w-4" /> : <Download className="h-4 w-4" />} {fmt.toUpperCase()}
              </a>
            ))}
            <button onClick={rescan} className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-3 py-2 text-sm text-cyan-100 transition hover:bg-cyan-400/20">
              <RotateCw className="h-4 w-4" /> Rescan
            </button>
            <button onClick={remove} aria-label="Delete scan" className="inline-flex items-center rounded-lg border border-white/10 px-3 py-2 text-slate-400 transition hover:border-rose-400/40 hover:text-rose-300">
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        )}
      </motion.header>

      <AnimatePresence mode="wait">
        {running || failed ? (
          <motion.div key="live" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0, scale: 0.98 }} className="grid gap-6 lg:grid-cols-[1.1fr_1fr]">
            <GlowCard className="p-6">
              <RadarScanner events={live} active={running} target={result.target} />
            </GlowCard>
            <div className="space-y-6">
              <GlowCard className="p-6">
                <SectionTitle icon={Activity} title={failed ? "Scan stopped" : "Scanning…"} subtitle={failed ? result.error ?? undefined : "Live progress"} />
                <PhaseTimeline events={live} failed={failed} />
              </GlowCard>
              <LiveLog events={live} active={running} />
            </div>
          </motion.div>
        ) : (
          <motion.div key="results" initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} className="space-y-6" data-testid="results">
            <div className="grid gap-6 lg:grid-cols-[1fr_1.2fr]">
              <GlowCard className="flex flex-col justify-center p-6">
                <RiskGauge score={result.risk_score ?? 0} grade={result.grade ?? "-"} />
              </GlowCard>
              <GlowCard className="p-6" delay={0.1}>
                <div className="mb-5 grid grid-cols-3 gap-3">
                  {[
                    { label: "Findings", value: totalFindings(result.counts), icon: TriangleAlert },
                    { label: "Assets", value: result.asset_count, icon: Boxes },
                    { label: "Services", value: result.assets.reduce((n, a) => n + a.services.length, 0), icon: Server },
                  ].map((stat) => (
                    <div key={stat.label} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                      <stat.icon className="mb-1 h-4 w-4 text-slate-500" />
                      <NumberTicker value={stat.value} className="text-2xl font-bold tabular-nums text-white" />
                      <p className="text-xs text-slate-500">{stat.label}</p>
                    </div>
                  ))}
                </div>
                <SeverityBars counts={result.counts} active={severity} onSelect={setSeverity} />
              </GlowCard>
            </div>

            {result.notes.length > 0 && (
              <div className="rounded-xl border border-amber-400/20 bg-amber-400/[0.05] p-4 text-sm text-amber-100/80">
                {result.notes.map((n) => <p key={n}>• {n}</p>)}
              </div>
            )}

            <GlowCard className="p-6">
              <SectionTitle icon={Waypoints} title="Attack surface map" subtitle="Hosts, services and discovered subdomains" />
              <AssetGraph result={result} />
            </GlowCard>

            <GlowCard className="p-6" glow="rgba(244,63,94,0.12)">
              <SectionTitle icon={ShieldAlert} title="Findings" subtitle="Click a finding for evidence, impact and remediation" />
              <FindingsList findings={result.findings} severity={severity} onSeverity={setSeverity} />
            </GlowCard>

            <div className="grid gap-6 lg:grid-cols-2">
              <GlowCard className="p-6">
                <SectionTitle icon={Boxes} title="Technology stack" />
                <TechStack assets={result.assets} />
              </GlowCard>
              <GlowCard className="p-6">
                <SectionTitle icon={Globe} title="DNS intelligence" />
                <DnsPanel result={result} />
              </GlowCard>
            </div>
            <GlowCard className="p-6">
              <SectionTitle icon={Server} title="Web services" />
              <ServicesTable assets={result.assets} />
            </GlowCard>
            <div className="grid gap-6 lg:grid-cols-2">
              <GlowCard className="p-6">
                <SectionTitle icon={Lock} title="TLS certificates" />
                <TlsPanel assets={result.assets} />
              </GlowCard>
              <GlowCard className="p-6">
                <SectionTitle icon={Network} title="Open ports" />
                <PortsPanel assets={result.assets} />
              </GlowCard>
            </div>
            <GlowCard className="p-6">
              <SectionTitle icon={Network} title="Subdomain inventory" subtitle="Unauthorized names are listed but never contacted" />
              <InventoryPanel result={result} />
            </GlowCard>
            <details className="glass rounded-2xl p-5 text-sm">
              <summary className="cursor-pointer text-slate-300">Scan timeline ({result.events.length} events)</summary>
              <div className="mt-4"><LiveLog events={result.events} active={false} /></div>
            </details>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
