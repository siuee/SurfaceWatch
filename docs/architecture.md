# SurfaceWatch Architecture

## Purpose

SurfaceWatch turns authorized external observations (DNS, certificates, web responses,
open ports) into durable, explainable findings. It is local-first: a FastAPI service on
127.0.0.1 with SQLite storage, a React dashboard served by the same process, and a CLI.

## Foundation

| Package | Responsibility |
|---|---|
| `app/core` | Configuration, hostname normalization, deny-by-default authorization, destination safety, connection pinning |
| `app/collectors` | Evidence producers (DNS, web, TLS, ports, subdomains, fingerprinting) |
| `app/database` | SQLAlchemy models (`assets`, `assessments`, `evidence`, `findings`, `scan_runs`) and sessions |
| `app/schemas` | Pydantic contracts for the API, evidence records and scan results |
| `app/services` | Scan orchestration, risk scoring, persistence, reports |
| `alembic` | Schema migrations |

## Modules

| Module | Responsibility |
|---|---|
| `app/core/pinning.py` | Resolve once, validate every address, return a `PinnedHost` the collectors connect to |
| `app/services/scope.py` | Scan-level authorization (adds the opt-in `localhost` lab target) |
| `app/collectors/dns_intel.py` | DNS records incl. CAA/SOA, SPF parsing, DMARC |
| `app/collectors/subdomains.py` | crt.sh + common-name discovery, bounded by `MAX_SUBDOMAINS` |
| `app/collectors/web.py` | Pinned HTTP(S) probes, manual re-authorized redirects, exposure and info probes |
| `app/collectors/fingerprint.py` | Technology + version detection from headers and HTML |
| `app/collectors/tls.py` | Certificate and protocol analysis over a pinned socket |
| `app/collectors/ports.py` | Opt-in TCP connect scan |
| `app/services/risk.py` | Findings, confidence labels, 0–100 score, A–F grade |
| `app/services/scan_engine.py` | Orchestrates phases, emits progress events, injectable collectors for tests |
| `app/services/scan_manager.py` | Background execution, concurrency limits, SSE fan-out, cancellation |
| `app/services/scan_store.py` | `scan_runs` table, finding lifecycle (open/resolved/reopened), diffs |
| `app/services/reports.py` | JSON / Markdown / HTML (escaped) reports |
| `app/cli.py`, `app/lab.py` | CLI and the deliberately vulnerable local lab |
| `web/` → `app/static` | React dashboard served by FastAPI |

## Scan flow

```mermaid
flowchart TD
  UI[Dashboard / CLI] --> API[POST /api/v2/scans]
  API --> Scope[authorize_scan_target + consent]
  Scope -->|deny| E403[400/403/422]
  Scope --> Manager[ScanManager]
  Manager --> Engine[ScanEngine]
  Engine --> DNS[dns_intel]
  Engine --> Subs[subdomains]
  Subs -->|in scope| Pin
  Subs -->|out of scope| Inventory[inventory only]
  Engine --> Pin[pin_host: resolve + validate]
  Pin --> Web[web + fingerprint]
  Pin --> TLS[tls]
  Pin --> Ports[ports, opt-in]
  Web & TLS & Ports & DNS --> Risk[risk.py]
  Risk --> Store[(SQLite scan_runs + lifecycle)]
  Engine -. events .-> SSE[SSE stream] -.-> UI
```

## Data model

```mermaid
erDiagram
  Asset ||--o{ Assessment : has
  Asset ||--o{ Finding : has
  Asset ||--o{ Evidence : has
  Assessment ||--o{ Evidence : captures
  ScanRun }o--|| Asset : targets
  ScanRun ||--|| Assessment : records
```

`scan_runs` stores each full scan result (JSON) for history, reports and diffs. Findings on
`findings` carry a lifecycle (open, resolved, reopened) that is only advanced by checks
that actually completed against the host.

## Security control placement

1. **Ingress validation:** `app/core/domain.py` rejects URLs, IP literals and malformed hostnames.
2. **Authorization:** `app/core/authorization.py` and `app/services/scope.py` enforce deny-by-default scope plus per-scan consent.
3. **Destination safety:** `app/core/destination_safety.py` blocks private, loopback, link-local, metadata and reserved ranges.
4. **Pinning:** `app/core/pinning.py` resolves once and every connection goes to the validated IP with the original Host/SNI.
5. **Collector bounds:** timeouts, streamed bodies capped at `MAX_RESPONSE_BYTES`, verified TLS, manual redirects, `trust_env=False`.
6. **Epistemic honesty:** every finding is labelled *observed*, *contextual* or *hypothesis*.
