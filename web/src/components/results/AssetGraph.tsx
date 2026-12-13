import { motion } from "motion/react";
import { useState } from "react";
import type { Asset, Finding, ScanResult } from "../../lib/types";
import { SEVERITY_STYLE } from "../../lib/utils";

const ORDER = ["critical", "high", "medium", "low", "info"] as const;

function worst(findings: Finding[]): (typeof ORDER)[number] | null {
  for (const s of ORDER) if (findings.some((f) => f.severity === s)) return s;
  return null;
}

/** Radial attack-surface map: root in the centre, hosts and services orbiting it. */
export function AssetGraph({ result }: { result: ScanResult }) {
  const [hover, setHover] = useState<string | null>(null);
  const root = result.assets.find((a) => a.type === "root") ?? result.assets[0];
  if (!root) return null;
  const others: { id: string; label: string; kind: "host" | "service" | "inventory"; asset?: Asset; parent: string }[] = [];
  for (const asset of result.assets) {
    if (asset !== root) others.push({ id: asset.host, label: asset.host, kind: "host", asset, parent: root.host });
  }
  for (const asset of result.assets) {
    for (const s of asset.services) others.push({ id: s.url, label: `${s.scheme}:${s.port}`, kind: "service", parent: asset.host });
  }
  for (const item of result.inventory.filter((i) => !i.authorized).slice(0, 8)) {
    others.push({ id: `inv-${item.name}`, label: item.name, kind: "inventory", parent: root.host });
  }

  const size = 520;
  const c = size / 2;
  const hosts = others.filter((o) => o.kind !== "service");
  const positions = new Map<string, { x: number; y: number }>([[root.host, { x: c, y: c }]]);
  hosts.forEach((h, i) => {
    const angle = (i / Math.max(1, hosts.length)) * Math.PI * 2 - Math.PI / 2;
    positions.set(h.id, { x: c + Math.cos(angle) * 165, y: c + Math.sin(angle) * 165 });
  });
  const services = others.filter((o) => o.kind === "service");
  const byParent = new Map<string, typeof services>();
  services.forEach((s) => byParent.set(s.parent, [...(byParent.get(s.parent) ?? []), s]));
  byParent.forEach((list, parent) => {
    const p = positions.get(parent) ?? { x: c, y: c };
    const isRoot = parent === root.host;
    const alone = isRoot && hosts.length === 0;
    const base = isRoot ? Math.PI / 4 : Math.atan2(p.y - c, p.x - c);
    const radius = alone ? 140 : isRoot ? 82 : 62;
    list.forEach((s, i) => {
      // With no other hosts, spread the root's services evenly around it.
      const angle = alone ? (i / list.length) * Math.PI * 2 - Math.PI / 2 : base + (i - (list.length - 1) / 2) * 0.7;
      positions.set(s.id, { x: p.x + Math.cos(angle) * radius, y: p.y + Math.sin(angle) * radius });
    });
  });

  const findingsFor = (id: string) => result.findings.filter((f) => f.asset.includes(id.replace(/^inv-/, "")));

  return (
    <div className="relative">
      <svg viewBox={`0 0 ${size} ${size}`} className="mx-auto w-full max-w-[560px]" role="img" aria-label="Attack surface map">
        <defs>
          <radialGradient id="node-root"><stop offset="0%" stopColor="#22d3ee" /><stop offset="100%" stopColor="#6366f1" /></radialGradient>
        </defs>
        {[90, 165, 230].map((r) => (
          <circle key={r} cx={c} cy={c} r={r} fill="none" stroke="rgba(148,163,184,0.08)" strokeDasharray="2 6" />
        ))}
        {others.map((o, i) => {
          const from = positions.get(o.parent)!;
          const to = positions.get(o.id)!;
          return (
            <motion.line
              key={`edge-${o.id}`}
              x1={from.x}
              y1={from.y}
              x2={to.x}
              y2={to.y}
              stroke={o.kind === "inventory" ? "rgba(148,163,184,0.25)" : "rgba(34,211,238,0.35)"}
              strokeDasharray={o.kind === "inventory" ? "3 4" : undefined}
              strokeWidth={hover === o.id ? 2 : 1}
              initial={{ pathLength: 0, opacity: 0 }}
              animate={{ pathLength: 1, opacity: 1 }}
              transition={{ duration: 0.8, delay: 0.2 + i * 0.05 }}
            />
          );
        })}
        {others.map((o, i) => {
          const p = positions.get(o.id)!;
          const sev = worst(o.kind === "service" ? result.findings.filter((f) => f.asset.startsWith(o.id)) : findingsFor(o.id));
          const color = o.kind === "inventory" ? "#64748b" : sev ? SEVERITY_STYLE[sev].hex : "#22d3ee";
          const r = o.kind === "service" ? (hosts.length === 0 ? 12 : 7) : 11;
          return (
            <motion.g
              key={o.id}
              initial={{ opacity: 0, scale: 0 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ type: "spring", stiffness: 220, damping: 15, delay: 0.4 + i * 0.05 }}
              style={{ originX: `${p.x}px`, originY: `${p.y}px` }}
              onPointerEnter={() => setHover(o.id)}
              onPointerLeave={() => setHover(null)}
              className="cursor-default"
            >
              <circle cx={p.x} cy={p.y} r={r + 8} fill={color} opacity={hover === o.id ? 0.25 : 0.1} />
              <circle cx={p.x} cy={p.y} r={r} fill="#0b1020" stroke={color} strokeWidth={2} />
              <text x={p.x} y={p.y + r + 14} textAnchor="middle" className="fill-slate-400 font-mono" fontSize={o.kind === "service" ? 9 : 10.5}>
                {o.label.length > 26 ? `${o.label.slice(0, 24)}…` : o.label}
              </text>
            </motion.g>
          );
        })}
        <motion.g initial={{ scale: 0 }} animate={{ scale: 1 }} transition={{ type: "spring", stiffness: 180, damping: 12 }} style={{ originX: `${c}px`, originY: `${c}px` }}>
          <circle cx={c} cy={c} r={34} fill="url(#node-root)" opacity={0.18}>
            <animate attributeName="r" values="30;40;30" dur="3s" repeatCount="indefinite" />
          </circle>
          <circle cx={c} cy={c} r={22} fill="url(#node-root)" />
          <text x={c} y={c + 44} textAnchor="middle" className="fill-white font-semibold" fontSize={13}>{root.host}</text>
        </motion.g>
      </svg>
      <div className="mt-2 flex flex-wrap justify-center gap-4 text-xs text-slate-500">
        <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-cyan-400" /> assessed</span>
        <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-slate-500" /> inventory only (not authorized)</span>
        <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-rose-500" /> colour = worst finding</span>
      </div>
    </div>
  );
}
