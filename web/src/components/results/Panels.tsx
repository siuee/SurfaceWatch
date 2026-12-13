import { motion } from "motion/react";
import { Boxes, Cookie, Globe, Lock, Network, Server, TriangleAlert } from "lucide-react";
import type { Asset, ScanResult } from "../../lib/types";
import { cn } from "../../lib/utils";
import { Pill } from "../ui/Badge";

export function SectionTitle({ icon: Icon, title, subtitle }: { icon: typeof Globe; title: string; subtitle?: string }) {
  return (
    <div className="mb-4 flex items-center gap-3">
      <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400/20 to-fuchsia-500/20 ring-1 ring-white/10">
        <Icon className="h-4 w-4 text-cyan-200" />
      </span>
      <div>
        <h3 className="text-base font-semibold text-white">{title}</h3>
        {subtitle && <p className="text-xs text-slate-500">{subtitle}</p>}
      </div>
    </div>
  );
}

export function TechStack({ assets }: { assets: Asset[] }) {
  const techs = new Map<string, { name: string; category: string; version?: string | null; outdated?: boolean }>();
  assets.forEach((a) => a.technologies.forEach((t) => techs.set(t.name, t)));
  if (techs.size === 0) return <p className="text-sm text-slate-500">No technologies fingerprinted.</p>;
  return (
    <div className="flex flex-wrap gap-2">
      {[...techs.values()].map((t, i) => (
        <motion.span
          key={t.name}
          initial={{ opacity: 0, scale: 0.8 }}
          whileInView={{ opacity: 1, scale: 1 }}
          viewport={{ once: true }}
          transition={{ delay: i * 0.04 }}
          whileHover={{ y: -3 }}
          className={cn(
            "inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 text-sm",
            t.outdated ? "border-amber-400/40 bg-amber-400/10 text-amber-100" : "border-white/10 bg-white/[0.03] text-slate-200",
          )}
          title={t.category}
        >
          {t.outdated && <TriangleAlert className="h-3.5 w-3.5 text-amber-300" />}
          <span className="font-medium">{t.name}</span>
          {t.version && <span className="font-mono text-xs text-slate-400">{t.version}</span>}
        </motion.span>
      ))}
    </div>
  );
}

export function ServicesTable({ assets }: { assets: Asset[] }) {
  const rows = assets.flatMap((a) => a.services.map((s) => ({ asset: a, s })));
  if (rows.length === 0) return <p className="text-sm text-slate-500">No web services were reachable (or live checks are disabled).</p>;
  return (
    <div className="scrollbar-thin overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase tracking-wider text-slate-500">
          <tr><th className="py-2 pr-4">URL</th><th className="pr-4">Status</th><th className="pr-4">Server</th><th className="pr-4">Title</th><th>Headers</th></tr>
        </thead>
        <tbody>
          {rows.map(({ s }) => {
            const missing = s.missing_headers?.length ?? 0;
            return (
              <tr key={s.url} className="border-t border-white/5">
                <td className="py-2.5 pr-4 font-mono text-xs text-cyan-200">{s.url}</td>
                <td className="pr-4"><Pill className={s.status_code < 400 ? "text-emerald-300" : "text-rose-300"}>{s.status_code}</Pill></td>
                <td className="pr-4 text-xs text-slate-400">{s.server ?? "-"}</td>
                <td className="max-w-[220px] truncate pr-4 text-xs text-slate-300">{s.title ?? "-"}</td>
                <td>
                  <span className="flex items-center gap-2 text-xs">
                    <span className="h-1.5 w-20 overflow-hidden rounded-full bg-white/10">
                      <span className="block h-full rounded-full bg-gradient-to-r from-emerald-400 to-cyan-400" style={{ width: `${((6 - missing) / 6) * 100}%` }} />
                    </span>
                    <span className="text-slate-500">{6 - missing}/6</span>
                    {s.cookies && s.cookies.length > 0 && (
                      <span className="flex items-center gap-1 text-slate-500"><Cookie className="h-3 w-3" />{s.cookies.length}</span>
                    )}
                  </span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function TlsPanel({ assets }: { assets: Asset[] }) {
  const entries = assets.flatMap((a) => a.tls);
  if (entries.length === 0) return <p className="text-sm text-slate-500">No TLS endpoints inspected.</p>;
  return (
    <div className="grid gap-3 md:grid-cols-2">
      {entries.map((t) => {
        const cert = t.certificate;
        const days = cert?.days_remaining ?? 0;
        const healthy = t.trusted && cert?.hostname_match && days > 14 && !t.legacy_tls;
        return (
          <div key={`${t.host}:${t.port}`} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-4">
            <div className="mb-3 flex items-center justify-between">
              <span className="flex items-center gap-2 font-mono text-sm text-slate-200"><Lock className={cn("h-4 w-4", healthy ? "text-emerald-300" : "text-amber-300")} />{t.host}:{t.port}</span>
              <Pill>{t.protocol}</Pill>
            </div>
            <dl className="grid grid-cols-[110px_1fr] gap-y-1.5 text-xs">
              <dt className="text-slate-500">Issuer</dt><dd className="text-slate-300">{cert?.issuer_cn ?? "-"}{cert?.self_signed ? " (self-signed)" : ""}</dd>
              <dt className="text-slate-500">Trusted</dt><dd className={t.trusted ? "text-emerald-300" : "text-rose-300"}>{t.trusted ? "yes" : `no - ${t.trust_error ?? ""}`}</dd>
              <dt className="text-slate-500">Hostname</dt><dd className={cert?.hostname_match ? "text-emerald-300" : "text-rose-300"}>{cert?.hostname_match ? "matches" : "mismatch"}</dd>
              <dt className="text-slate-500">Key</dt><dd className="text-slate-300">{cert?.key_type} {cert?.key_size ?? ""}</dd>
              <dt className="text-slate-500">Expires</dt>
              <dd>
                <span className={days < 14 ? "text-amber-300" : "text-slate-300"}>{days} days</span>
                <span className="mt-1 block h-1 w-full overflow-hidden rounded-full bg-white/10">
                  <motion.span className="block h-full rounded-full bg-gradient-to-r from-rose-400 via-amber-300 to-emerald-400" initial={{ width: 0 }} whileInView={{ width: `${Math.max(3, Math.min(100, (days / 365) * 100))}%` }} viewport={{ once: true }} transition={{ duration: 1 }} />
                </span>
              </dd>
            </dl>
          </div>
        );
      })}
    </div>
  );
}

export function DnsPanel({ result }: { result: ScanResult }) {
  const records = result.dns.records ?? {};
  const types = Object.entries(records).filter(([, v]) => v.length > 0);
  return (
    <div className="space-y-3">
      {result.dns.error && <p className="text-sm text-rose-300">{result.dns.error}</p>}
      <div className="grid gap-2 sm:grid-cols-2">
        {types.map(([type, values]) => (
          <div key={type} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
            <p className="mb-1 text-xs font-semibold tracking-wider text-fuchsia-300">{type}</p>
            {values.slice(0, 6).map((v) => <p key={v} className="truncate font-mono text-xs text-slate-300" title={v}>{v}</p>)}
            {values.length > 6 && <p className="text-xs text-slate-500">+{values.length - 6} more</p>}
          </div>
        ))}
      </div>
      {!result.lab && (
        <div className="flex flex-wrap gap-2 text-xs">
          <Pill className={result.dns.spf ? "text-emerald-300" : "text-rose-300"}>SPF: {result.dns.spf ? "present" : "missing"}</Pill>
          <Pill className={result.dns.dmarc ? "text-emerald-300" : "text-rose-300"}>DMARC: {result.dns.dmarc ? "present" : "missing"}</Pill>
        </div>
      )}
    </div>
  );
}

export function InventoryPanel({ result }: { result: ScanResult }) {
  if (result.inventory.length === 0) return <p className="text-sm text-slate-500">No subdomains discovered{result.lab ? " (not applicable to the lab target)" : ""}.</p>;
  return (
    <ul className="grid gap-2 sm:grid-cols-2">
      {result.inventory.map((i) => (
        <li key={i.name} className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
          <span className="truncate font-mono text-xs text-slate-200">{i.name}</span>
          <span className="flex shrink-0 gap-1">
            <Pill className={i.status === "live" ? "text-emerald-300" : "text-slate-400"}>{i.status}</Pill>
            <Pill className={i.authorized ? "text-cyan-300" : "text-slate-500"}>{i.authorized ? "scanned" : "inventory"}</Pill>
          </span>
        </li>
      ))}
    </ul>
  );
}

export function PortsPanel({ assets }: { assets: Asset[] }) {
  const rows = assets.filter((a) => a.ports);
  if (rows.length === 0) return <p className="text-sm text-slate-500">Port scan was not enabled for this scan.</p>;
  return (
    <div className="space-y-3">
      {rows.map((a) => (
        <div key={a.host}>
          <p className="mb-2 flex items-center gap-2 text-xs text-slate-400"><Server className="h-3.5 w-3.5" />{a.host} · {a.ports!.scanned} ports checked</p>
          <div className="flex flex-wrap gap-2">
            {a.ports!.open.length === 0 && <span className="text-xs text-slate-500">no open ports</span>}
            {a.ports!.open.map((p) => (
              <span key={p.port} className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-1 font-mono text-xs" title={p.banner ?? undefined}>
                <span className="text-cyan-200">{p.port}</span> <span className="text-slate-500">{p.service}</span>
              </span>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

export const PanelIcons = { Boxes, Globe, Lock, Network, Server };
