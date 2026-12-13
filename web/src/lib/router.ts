import { useEffect, useState } from "react";

export type Route =
  | { name: "home" }
  | { name: "scan"; id: string }
  | { name: "history" }
  | { name: "compare"; base: string; compare: string };

export function parseHash(hash: string): Route {
  const path = hash.replace(/^#/, "") || "/";
  const scan = path.match(/^\/scan\/([A-Za-z0-9-]{1,64})$/);
  if (scan) return { name: "scan", id: scan[1] };
  if (path === "/history") return { name: "history" };
  const compare = path.match(/^\/compare\/([A-Za-z0-9-]{1,64})\/([A-Za-z0-9-]{1,64})$/);
  if (compare) return { name: "compare", base: compare[1], compare: compare[2] };
  return { name: "home" };
}

export function navigate(path: string) {
  window.location.hash = path;
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  useEffect(() => {
    const onChange = () => {
      setRoute(parseHash(window.location.hash));
      window.scrollTo({ top: 0, behavior: "smooth" });
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}
