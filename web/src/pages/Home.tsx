import { motion } from "motion/react";
import { Fingerprint, Globe, Lock, Network, Radar, ShieldCheck, Sparkles } from "lucide-react";
import { useEffect, useState } from "react";
import { ScanLauncher } from "../components/scan/ScanLauncher";
import { ScanCard } from "../components/ScanCard";
import { GlowCard } from "../components/ui/GlowCard";
import { TextGenerate } from "../components/ui/TextGenerate";
import { api } from "../lib/api";
import type { ScanSummary, ScopeInfo } from "../lib/types";

const FEATURES = [
  { icon: Globe, title: "DNS intelligence", text: "A, AAAA, MX, NS, TXT, CAA and SOA records, plus SPF and DMARC email-spoofing checks." },
  { icon: Network, title: "Subdomain discovery", text: "Certificate-transparency logs and common names. Discoveries are inventoried, never auto-scanned." },
  { icon: Lock, title: "TLS analysis", text: "Expiry, trust chain, hostname match, key strength and legacy TLS 1.0/1.1 support." },
  { icon: Fingerprint, title: "Tech fingerprinting", text: "Servers, frameworks and libraries from headers, cookies and HTML, with outdated-version hints." },
  { icon: ShieldCheck, title: "Pinned connections", text: "Every request goes to a validated public IP, which defeats DNS rebinding and SSRF tricks." },
  { icon: Sparkles, title: "Evidence-backed findings", text: "Each finding shows evidence, impact, remediation and a confidence label. No scare scores." },
];

export function Home({ scope }: { scope: ScopeInfo | null }) {
  const [recent, setRecent] = useState<ScanSummary[]>([]);
  useEffect(() => {
    api.list().then((s) => setRecent(s.slice(0, 6))).catch(() => setRecent([]));
  }, []);

  return (
    <div className="mx-auto max-w-6xl px-4 pb-24 sm:px-6">
      <section className="pt-14 text-center sm:pt-20">
        <motion.div
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="mx-auto mb-6 inline-flex items-center gap-2 rounded-full border border-cyan-400/20 bg-cyan-400/[0.06] px-3 py-1 text-xs text-cyan-200"
        >
          <Radar className="h-3.5 w-3.5" /> Attack Surface Intelligence · authorized targets only
        </motion.div>
        <h1 className="mx-auto max-w-4xl text-4xl font-bold leading-[1.05] tracking-tight text-white sm:text-6xl">
          <TextGenerate text="See your attack surface" />
          <br />
          <TextGenerate text="the way attackers do." delay={0.3} wordClassName="text-gradient pb-2" />
        </h1>
        <motion.p initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.8 }} className="mx-auto mt-5 max-w-2xl text-base text-slate-400 sm:text-lg">
          SurfaceWatch maps the public footprint of domains you own: DNS, subdomains, web services, TLS and exposed files. It then turns
          what it observes into prioritized, explainable findings.
        </motion.p>
      </section>

      <section className="mt-10">
        <ScanLauncher scope={scope} />
      </section>

      {recent.length > 0 && (
        <section className="mt-16">
          <div className="mb-4 flex items-end justify-between">
            <h2 className="text-lg font-semibold text-white">Recent scans</h2>
            <a href="#/history" className="text-sm text-cyan-300 hover:underline">View history →</a>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {recent.map((s, i) => <ScanCard key={s.id} scan={s} index={i} />)}
          </div>
        </section>
      )}

      <section className="mt-20">
        <h2 className="mb-6 text-center text-2xl font-semibold text-white">What it checks</h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((f, i) => (
            <GlowCard key={f.title} delay={i * 0.06} className="p-5">
              <f.icon className="mb-3 h-6 w-6 text-cyan-300" />
              <h3 className="mb-1 font-semibold text-white">{f.title}</h3>
              <p className="text-sm text-slate-400">{f.text}</p>
            </GlowCard>
          ))}
        </div>
      </section>
    </div>
  );
}
