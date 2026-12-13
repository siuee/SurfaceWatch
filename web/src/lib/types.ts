export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  asset: string;
  evidence: string;
  impact: string;
  remediation: string;
  confidence: "observed" | "contextual" | "hypothesis" | string;
  references: string[];
}

export interface ScanOptions {
  subdomains: boolean;
  http: boolean;
  tls: boolean;
  ports: boolean;
  exposures: boolean;
  max_subdomains: number;
  port_list?: number[] | null;
  http_ports?: number[] | null;
}

export interface ScanSummary {
  id: string;
  target: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled" | string;
  started_at: string;
  finished_at?: string | null;
  risk_score?: number | null;
  grade?: string | null;
  counts: Partial<Record<Severity, number>>;
  asset_count: number;
  error?: string | null;
  lab?: boolean;
}

export interface Technology {
  name: string;
  category: string;
  version?: string | null;
  outdated?: boolean;
}

export interface Service {
  url: string;
  scheme: string;
  port: number;
  status_code: number;
  title?: string | null;
  server?: string | null;
  missing_headers?: string[];
  security_headers?: Record<string, string | null>;
  cookies?: { name: string; secure: boolean; httponly: boolean; samesite: string | null }[];
  redirect_chain?: { url: string; status: number }[];
  technologies?: (Technology & { evidence: string[] })[];
}

export interface TlsInfo {
  host: string;
  port: number;
  protocol?: string;
  cipher?: string;
  trusted?: boolean;
  trust_error?: string | null;
  legacy_tls?: boolean | null;
  certificate?: {
    subject_cn?: string | null;
    issuer_cn?: string | null;
    issuer_org?: string | null;
    sans?: string[];
    not_after?: string;
    days_remaining?: number;
    self_signed?: boolean;
    hostname_match?: boolean;
    key_type?: string;
    key_size?: number | null;
  } | null;
}

export interface Asset {
  host: string;
  type: "root" | "subdomain" | string;
  addresses: string[];
  sources: string[];
  status: string;
  services: Service[];
  technologies: Technology[];
  tls: TlsInfo[];
  ports?: { open: { port: number; service: string; banner?: string | null }[]; scanned: number } | null;
}

export interface ScanEvent {
  type: "queued" | "status" | "phase" | "finding" | "asset" | "service" | "tls" | "ports" | "log" | "done" | "ping" | string;
  t?: number;
  phase?: string;
  status?: string;
  message?: string;
  severity?: Severity;
  title?: string;
  asset?: string;
  host?: string;
  url?: string;
  grade?: string;
  risk_score?: number;
  score?: number;
  error?: string;
  [key: string]: unknown;
}

export interface ScanResult extends ScanSummary {
  options: Partial<ScanOptions>;
  assets: Asset[];
  inventory: { name: string; status: string; authorized: boolean; sources: string[]; addresses: string[] }[];
  dns: { records?: Record<string, string[]>; spf?: string | null; dmarc?: string | null; error?: string | null };
  findings: Finding[];
  events: ScanEvent[];
  notes: string[];
}

export interface ScopeInfo {
  authorized_domains: string[];
  allow_subdomains: boolean;
  live_checks: boolean;
  ct_logs: boolean;
  lab_target: boolean;
  port_scan: boolean;
  notice: string;
}

export interface ScanDiff {
  base: string;
  compare: string;
  target: string;
  score_change: number;
  new_findings: Finding[];
  resolved_findings: Finding[];
  unchanged_findings: number;
  new_assets: string[];
  removed_assets: string[];
}
