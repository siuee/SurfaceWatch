import { AnimatePresence, motion } from "motion/react";
import { ChevronDown, Eye, ListFilter, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { SEVERITIES, type Finding, type Severity } from "../../lib/types";
import { cn, SEVERITY_STYLE } from "../../lib/utils";
import { Pill, SeverityBadge } from "../ui/Badge";

const CONFIDENCE_HELP: Record<string, string> = {
  observed: "Directly measured on the target",
  contextual: "A missing control; importance depends on the application",
  hypothesis: "Inferred (e.g. from a version banner) - verify before acting",
};

export function filterFindings(findings: Finding[], severity: Severity | null, query: string, category: string | null): Finding[] {
  const q = query.trim().toLowerCase();
  return findings.filter(
    (f) =>
      (!severity || f.severity === severity) &&
      (!category || f.category === category) &&
      (!q || `${f.title} ${f.asset} ${f.category} ${f.evidence}`.toLowerCase().includes(q)),
  );
}

export function FindingsList({
  findings,
  severity,
  onSeverity,
}: {
  findings: Finding[];
  severity: Severity | null;
  onSeverity: (s: Severity | null) => void;
}) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const categories = useMemo(() => [...new Set(findings.map((f) => f.category))].sort(), [findings]);
  const visible = filterFindings(findings, severity, query, category);

  return (
    <div>
      <div className="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center">
        <div className="flex flex-1 items-center gap-2 rounded-xl border border-white/10 bg-ink-950/60 px-3">
          <Search className="h-4 w-4 text-slate-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search findings, assets, evidence…"
            className="h-10 w-full bg-transparent text-sm outline-none placeholder:text-slate-600"
            aria-label="Search findings"
          />
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <ListFilter className="h-4 w-4 text-slate-500" />
          {SEVERITIES.map((s) => (
            <button
              key={s}
              onClick={() => onSeverity(severity === s ? null : s)}
              className={cn(
                "rounded-full px-2.5 py-1 text-xs font-medium ring-1 transition",
                severity === s ? cn(SEVERITY_STYLE[s].bg, SEVERITY_STYLE[s].text, SEVERITY_STYLE[s].ring) : "text-slate-400 ring-white/10 hover:text-slate-200",
              )}
            >
              {SEVERITY_STYLE[s].label}
            </button>
          ))}
        </div>
      </div>
      <div className="mb-4 flex flex-wrap gap-1.5">
        {categories.map((c) => (
          <button
            key={c}
            onClick={() => setCategory(category === c ? null : c)}
            className={cn("rounded-md border px-2 py-0.5 text-xs transition", category === c ? "border-cyan-400/50 bg-cyan-400/10 text-cyan-200" : "border-white/10 text-slate-400 hover:text-slate-200")}
          >
            {c}
          </button>
        ))}
      </div>

      <motion.ul layout className="space-y-2" data-testid="findings">
        <AnimatePresence initial={false}>
          {visible.map((f, i) => {
            const expanded = open === f.id;
            const style = SEVERITY_STYLE[f.severity];
            return (
              <motion.li
                layout
                key={f.id}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0, transition: { delay: Math.min(i, 12) * 0.03 } }}
                exit={{ opacity: 0, scale: 0.98 }}
                className="overflow-hidden rounded-xl border border-white/[0.06] bg-white/[0.02]"
                style={{ boxShadow: expanded ? `inset 3px 0 0 ${style.hex}` : `inset 2px 0 0 ${style.hex}99` }}
              >
                <button onClick={() => setOpen(expanded ? null : f.id)} className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-white/[0.03]" aria-expanded={expanded}>
                  <SeverityBadge severity={f.severity} className="w-[86px] justify-center" />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm font-medium text-slate-100">{f.title}</span>
                    <span className="block truncate font-mono text-xs text-slate-500">{f.asset}</span>
                  </span>
                  <Pill className="hidden md:inline-flex">{f.category}</Pill>
                  <motion.span animate={{ rotate: expanded ? 180 : 0 }}>
                    <ChevronDown className="h-4 w-4 text-slate-500" />
                  </motion.span>
                </button>
                <AnimatePresence initial={false}>
                  {expanded && (
                    <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.25 }}>
                      <dl className="grid gap-x-6 gap-y-3 border-t border-white/5 px-4 py-4 text-sm md:grid-cols-[140px_1fr]">
                        <dt className="text-slate-500">Evidence</dt>
                        <dd><code className="block whitespace-pre-wrap break-words rounded-lg bg-ink-950/80 p-2.5 font-mono text-xs text-cyan-200">{f.evidence}</code></dd>
                        <dt className="text-slate-500">Why it matters</dt>
                        <dd className="text-slate-300">{f.impact}</dd>
                        <dt className="text-slate-500">Remediation</dt>
                        <dd className="text-emerald-200/90">{f.remediation}</dd>
                        <dt className="text-slate-500">Confidence</dt>
                        <dd className="flex items-center gap-2 text-slate-300">
                          <Eye className="h-3.5 w-3.5 text-slate-500" /> {f.confidence}
                          <span className="text-xs text-slate-500">· {CONFIDENCE_HELP[f.confidence] ?? ""}</span>
                        </dd>
                        {f.references.length > 0 && (
                          <>
                            <dt className="text-slate-500">References</dt>
                            <dd className="flex flex-col gap-1">
                              {f.references.map((r) =>
                                /^https:\/\//.test(r) ? (
                                  <a key={r} href={r} target="_blank" rel="noreferrer noopener" className="truncate text-sky-300 hover:underline">{r}</a>
                                ) : (
                                  <span key={r}>{r}</span>
                                ),
                              )}
                            </dd>
                          </>
                        )}
                      </dl>
                    </motion.div>
                  )}
                </AnimatePresence>
              </motion.li>
            );
          })}
        </AnimatePresence>
      </motion.ul>
      {visible.length === 0 && (
        <p className="rounded-xl border border-dashed border-white/10 p-8 text-center text-sm text-slate-500">
          {findings.length === 0 ? "No findings. This surface looks well hardened." : "No findings match these filters."}
        </p>
      )}
    </div>
  );
}
