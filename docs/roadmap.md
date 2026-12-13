# SurfaceWatch 30-Day Roadmap

## v1.0 status

Delivered ahead of plan: pinned transport and manual re-validated redirects, inventory
enrichment without scope expansion, scan history with finding lifecycle and diffs,
JSON/Markdown/HTML reports, risk score and grade with confidence labels, TLS and
opt-in port checks, CT-log subdomain discovery, a CLI, an animated dashboard, a local
practice lab and CI. Still open: CVE/EPSS/KEV enrichment, scheduled rescans, PDF
export, analyst feedback, copilot.

## Days 1–3 — Secure foundation (current)

- [x] Modular FastAPI architecture
- [x] Deny-by-default authorization + domain validation
- [x] DNS collector with structured evidence
- [x] HTTP collector (fixture + gated live)
- [x] SQLite schema + Alembic
- [x] REST API + Pytest coverage baseline
- [x] Operator UX polish for authorization errors
- [x] Connection-pinned HTTP transport prototype

## Days 4–7 — Safer live HTTP and inventory

- Implement IP-pinned HTTPX transport (resolve → validate → connect to IP + Host header)
- Certificate SAN validation against authorized hostname
- Explicit redirect policy (same-host only, re-validate destination)
- Asset inventory enrichment from DNS without expanding auth scope
- OpenAPI examples and Postman/HTTP file for demos

## Days 8–12 — Correlation and change detection

- Evidence fingerprint diff across assessments
- “What changed since last scan” API
- Finding lifecycle (open / resolved / regressing)
- Basic severity heuristics still labeled contextual/derived
- Export assessment JSON for offline review

## Days 13–17 — Enrichment (still explainable)

- Local CVE/CVSS feed import (no paid APIs required)
- Optional EPSS/CISA KEV enrichment from published datasets
- Finding ↔ enrichment join tables
- Confidence scoring rubric (documented, testable)

## Days 18–22 — Monitoring loop

- Scheduled reassessment job (local scheduler)
- Anomaly flags on sudden DNS/HTTP header changes
- Remediation verification workflow (re-check after fix)
- What-if remediation stubs (non-AI)

## Days 23–27 — Reporting and analyst feedback

- Professional Markdown/PDF report generator
- Analyst feedback capture on finding usefulness
- Audit log of authorization decisions and collection modes
- Hardening pass on logging redaction

## Days 28–30 — Copilot readiness (still offline-first)

- Retrieval over stored evidence only
- Prompt-injection threat tests using hostile fixtures
- No automatic tool execution from model output
- Decision: ship read-only copilot prototype or defer

## Explicit non-goals for the first 30 days

- Public SaaS multi-tenancy
- Intrusive exploitation modules
- Unrestricted internet scanning
- Blind trust of model-generated findings
