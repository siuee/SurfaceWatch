import type { ScanDiff, ScanEvent, ScanOptions, ScanResult, ScanSummary, ScopeInfo } from "./types";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public scanId?: string) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch {
    throw new ApiError(0, "network", "Cannot reach the SurfaceWatch API. Is the server running?");
  }
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* non-JSON error body */
  }
  if (!response.ok) {
    throw toApiError(response.status, data, text);
  }
  return data as T;
}

export function toApiError(status: number, data: unknown, fallback = ""): ApiError {
  const detail = (data as { detail?: unknown } | null)?.detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const d = detail as { code?: string; message?: string; scan_id?: string };
    return new ApiError(status, d.code ?? "error", d.message ?? "Request failed", d.scan_id);
  }
  if (Array.isArray(detail)) {
    const first = detail[0] as { loc?: unknown[]; msg?: string } | undefined;
    const field = first?.loc?.slice(1).join(".") || "request";
    return new ApiError(status, "validation", `${field}: ${first?.msg ?? "invalid value"}`);
  }
  if (typeof detail === "string") return new ApiError(status, "error", detail);
  return new ApiError(status, "error", fallback || `Request failed (${status})`);
}

export const api = {
  scope: () => request<ScopeInfo>("/api/v2/scope"),
  list: (target?: string) =>
    request<ScanSummary[]>(`/api/v2/scans${target ? `?target=${encodeURIComponent(target)}` : ""}`),
  get: (id: string) => request<ScanResult>(`/api/v2/scans/${encodeURIComponent(id)}`),
  start: (domain: string, options: Partial<ScanOptions>, authorized: boolean) =>
    request<ScanSummary>("/api/v2/scans", {
      method: "POST",
      body: JSON.stringify({ domain, options, authorized }),
    }),
  remove: (id: string) => request<void>(`/api/v2/scans/${encodeURIComponent(id)}`, { method: "DELETE" }),
  diff: (base: string, compare: string) =>
    request<ScanDiff>(`/api/v2/diff?base=${encodeURIComponent(base)}&compare=${encodeURIComponent(compare)}`),
  reportUrl: (id: string, fmt: "json" | "md" | "html", download = false) =>
    `/api/v2/scans/${encodeURIComponent(id)}/report.${fmt}${download ? "?download=true" : ""}`,
};

/** Subscribe to live scan events (Server-Sent Events). Returns an unsubscribe function. */
export function subscribe(id: string, onEvent: (event: ScanEvent) => void, onError?: () => void): () => void {
  const source = new EventSource(`/api/v2/scans/${encodeURIComponent(id)}/events`);
  let closed = false;
  source.onmessage = (message) => {
    try {
      const event = JSON.parse(message.data) as ScanEvent;
      if (event.type === "ping") return;
      onEvent(event);
      if (event.type === "done") {
        closed = true;
        source.close();
      }
    } catch {
      /* ignore malformed event */
    }
  };
  source.onerror = () => {
    if (!closed) {
      source.close();
      onError?.();
    }
  };
  return () => {
    closed = true;
    source.close();
  };
}
