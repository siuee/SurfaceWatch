import { AnimatePresence, motion } from "motion/react";
import { FlaskConical, Globe, Lock, Radar, ShieldAlert } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../../lib/api";
import { navigate } from "../../lib/router";
import type { ScanOptions, ScopeInfo } from "../../lib/types";
import { cn, validateDomain } from "../../lib/utils";
import { ShimmerButton } from "../ui/ShimmerButton";
import { Switch } from "../ui/Switch";
import { useToast } from "../ui/Toaster";

export function ScanLauncher({ scope }: { scope: ScopeInfo | null }) {
  const toast = useToast();
  const inputRef = useRef<HTMLInputElement>(null);
  const [domain, setDomain] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [touched, setTouched] = useState(false);
  const [options, setOptions] = useState<Partial<ScanOptions>>({ subdomains: true, tls: true, http: true, ports: false, exposures: true });
  const error = touched ? validateDomain(domain) : null;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "/" && document.activeElement?.tagName !== "INPUT") {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    const problem = validateDomain(domain);
    if (problem) return;
    if (!authorized) {
      toast("error", "Please confirm you are authorized to assess this target.");
      return;
    }
    setBusy(true);
    try {
      const scan = await api.start(domain.trim().toLowerCase().replace(/\.$/, ""), options, true);
      navigate(`/scan/${scan.id}`);
    } catch (err) {
      const apiErr = err as ApiError;
      if (apiErr.code === "already_running" && apiErr.scanId) {
        toast("success", "A scan of this target is already running; opening it.");
        navigate(`/scan/${apiErr.scanId}`);
      } else {
        toast("error", apiErr.message);
      }
    } finally {
      setBusy(false);
    }
  };

  const suggestions = [...(scope?.authorized_domains ?? []), ...(scope?.lab_target ? ["localhost"] : [])];

  return (
    <motion.form
      onSubmit={submit}
      initial={{ opacity: 0, y: 24 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.7, delay: 0.35, ease: [0.22, 1, 0.36, 1] }}
      className="glass relative mx-auto w-full max-w-3xl rounded-3xl p-5 shadow-[0_0_80px_-20px_rgba(34,211,238,0.35)] sm:p-7"
      aria-label="Start a scan"
    >
      <label htmlFor="domain" className="mb-2 block text-xs font-semibold uppercase tracking-[0.2em] text-cyan-300/80">
        Target domain
      </label>
      <div className="flex flex-col gap-3 sm:flex-row">
        <div
          className={cn(
            "relative flex flex-1 items-center rounded-xl border bg-ink-950/70 px-4 transition",
            error ? "border-rose-500/60" : "border-white/10 focus-within:border-cyan-400/60 focus-within:shadow-[0_0_0_4px_rgba(34,211,238,0.12)]",
          )}
        >
          <Globe className="mr-3 h-5 w-5 text-slate-500" />
          <input
            ref={inputRef}
            id="domain"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            onBlur={() => setTouched(true)}
            placeholder={suggestions[0] ?? "example.com"}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={Boolean(error)}
            aria-describedby={error ? "domain-error" : undefined}
            className="h-12 w-full bg-transparent font-mono text-base text-white outline-none placeholder:text-slate-600"
          />
          <kbd className="hidden rounded border border-white/10 px-1.5 text-[10px] text-slate-500 sm:block">/</kbd>
        </div>
        <ShimmerButton type="submit" disabled={busy} className="h-[50px] sm:w-44" data-testid="start-scan">
          <Radar className={cn("h-4 w-4", busy && "animate-spin")} />
          {busy ? "Launching" : "Start scan"}
        </ShimmerButton>
      </div>
      <AnimatePresence>
        {error && (
          <motion.p id="domain-error" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: "auto" }} exit={{ opacity: 0, height: 0 }} className="mt-2 text-sm text-rose-300">
            {error}
          </motion.p>
        )}
      </AnimatePresence>

      {suggestions.length > 0 && (
        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-500">
          <span>In scope:</span>
          {suggestions.map((s) => (
            <button
              type="button"
              key={s}
              onClick={() => {
                setDomain(s);
                setTouched(true);
              }}
              className="inline-flex items-center gap-1 rounded-full border border-white/10 bg-white/[0.03] px-2.5 py-1 font-mono text-slate-300 transition hover:border-cyan-400/50 hover:text-cyan-200"
            >
              {s === "localhost" ? <FlaskConical className="h-3 w-3 text-fuchsia-300" /> : <Lock className="h-3 w-3 text-cyan-300" />}
              {s === "localhost" ? "localhost (practice lab)" : s}
            </button>
          ))}
        </div>
      )}

      <div className="mt-5 grid gap-2 sm:grid-cols-2">
        <Switch label="Subdomain discovery" hint="CT logs + common names" checked={!!options.subdomains} onChange={(v) => setOptions({ ...options, subdomains: v })} />
        <Switch label="Web & exposure checks" hint="Headers, cookies, CORS, .git/.env" checked={!!options.http} onChange={(v) => setOptions({ ...options, http: v })} />
        <Switch label="TLS certificate analysis" hint="Expiry, trust, hostname, legacy TLS" checked={!!options.tls} onChange={(v) => setOptions({ ...options, tls: v })} />
        <Switch
          label="Port scan (common services)"
          hint={scope?.port_scan === false ? "Disabled by server policy" : "TCP connect to ~28 risky ports"}
          disabled={scope?.port_scan === false}
          checked={!!options.ports}
          onChange={(v) => setOptions({ ...options, ports: v })}
        />
      </div>

      <label className="mt-5 flex cursor-pointer items-start gap-3 rounded-xl border border-amber-400/20 bg-amber-400/[0.06] p-3.5">
        <input
          type="checkbox"
          checked={authorized}
          onChange={(e) => setAuthorized(e.target.checked)}
          className="mt-0.5 h-4 w-4 accent-cyan-400"
          data-testid="authorize"
        />
        <span className="text-sm text-amber-100/90">
          <span className="flex items-center gap-1.5 font-semibold text-amber-200">
            <ShieldAlert className="h-4 w-4" /> I own this target or have written permission to assess it.
          </span>
          <span className="mt-1 block text-xs text-amber-100/60">
            {scope?.notice ?? "Only scan systems you own or are explicitly authorized to test."}
          </span>
        </span>
      </label>
      {scope && !scope.live_checks && (
        <p className="mt-3 text-xs text-slate-500">
          Live checks are off on this server (ENABLE_LIVE_HTTP=false): real domains get passive DNS intelligence only. The local lab is always fully scannable.
        </p>
      )}
    </motion.form>
  );
}
