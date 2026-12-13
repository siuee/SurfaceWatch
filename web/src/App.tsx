import { motion } from "motion/react";
import { History, House, Radar } from "lucide-react";
import { useEffect, useState } from "react";
import { Background } from "./components/ui/Background";
import { ToastProvider } from "./components/ui/Toaster";
import { api } from "./lib/api";
import { useRoute } from "./lib/router";
import type { ScopeInfo } from "./lib/types";
import { cn } from "./lib/utils";
import { ComparePage, HistoryPage } from "./pages/HistoryPage";
import { Home } from "./pages/Home";
import { ScanPage } from "./pages/ScanPage";

function Nav({ active, scope }: { active: string; scope: ScopeInfo | null }) {
  const links = [
    { href: "#/", label: "Scan", icon: House, key: "home" },
    { href: "#/history", label: "History", icon: History, key: "history" },
  ];
  return (
    <header className="sticky top-0 z-40 border-b border-white/[0.05] bg-ink-950/60 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
        <a href="#/" className="flex items-center gap-2.5">
          <span className="relative flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-400 to-fuchsia-500">
            <Radar className="h-4.5 w-4.5 text-white" />
            <span className="absolute inset-0 animate-ping rounded-lg bg-cyan-400/30 [animation-duration:3s]" />
          </span>
          <span className="text-lg font-bold tracking-tight text-white">Surface<span className="text-gradient">Watch</span></span>
        </a>
        <nav className="flex items-center gap-1">
          {links.map((l) => (
            <a key={l.key} href={l.href} className={cn("relative rounded-lg px-3 py-1.5 text-sm transition", active === l.key ? "text-white" : "text-slate-400 hover:text-slate-200")}>
              {active === l.key && <motion.span layoutId="nav-pill" className="absolute inset-0 rounded-lg bg-white/[0.07] ring-1 ring-white/10" transition={{ type: "spring", stiffness: 400, damping: 30 }} />}
              <span className="relative flex items-center gap-1.5"><l.icon className="h-4 w-4" />{l.label}</span>
            </a>
          ))}
          {scope && (
            <span className={cn("ml-2 hidden items-center gap-1.5 rounded-full px-2.5 py-1 text-xs sm:inline-flex", scope.live_checks ? "bg-emerald-400/10 text-emerald-300" : "bg-slate-500/10 text-slate-400")} title="Server-side live check policy">
              <span className={cn("h-1.5 w-1.5 rounded-full", scope.live_checks ? "bg-emerald-400" : "bg-slate-500")} />
              {scope.live_checks ? "live checks on" : "passive mode"}
            </span>
          )}
        </nav>
      </div>
    </header>
  );
}

export default function App() {
  const route = useRoute();
  const [scope, setScope] = useState<ScopeInfo | null>(null);
  useEffect(() => {
    api.scope().then(setScope).catch(() => setScope(null));
  }, []);

  return (
    <ToastProvider>
      <Background />
      <Nav active={route.name === "scan" || route.name === "compare" ? "history" : route.name} scope={scope} />
      <main>
        {route.name === "home" && <Home scope={scope} />}
        {route.name === "scan" && <ScanPage key={route.id} id={route.id} />}
        {route.name === "history" && <HistoryPage />}
        {route.name === "compare" && <ComparePage base={route.base} compare={route.compare} />}
      </main>
      <footer className="border-t border-white/[0.05] py-8 text-center text-xs text-slate-600">
        SurfaceWatch · scan only what you own or are authorized to test · <a className="hover:text-cyan-300" href="/docs">API docs</a>
      </footer>
    </ToastProvider>
  );
}
