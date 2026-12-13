# SurfaceWatch Threat Model

_Originally written for Day 1; v1.0 status notes are inline._

## Scope

This threat model covers the local FastAPI assessment service running on localhost with SQLite. It assumes an operator with shell access to the host and potential malicious assessment *targets* (DNS/HTTP responses), not a multi-tenant SaaS boundary.

## Assets to protect

- Operator workstation / loopback services
- Cloud metadata and internal network reachability (SSRF)
- Assessment database integrity and confidentiality
- Authorization policy integrity (`AUTHORIZED_DOMAINS`)
- Future AI context windows (prompt injection surface)

## Threats and mitigations

### 1. Unauthorized assessment

**Threat:** Operator (or compromised client) assesses domains without permission, creating legal/ethics risk.

**Mitigations (Day 1):**
- Deny-by-default `AUTHORIZED_DOMAINS`
- Exact-match authorization; subdomains only when `ALLOW_SUBDOMAINS=true`
- Lookalike / suffix confusion rejection messaging
- Authorization enforced before collectors run

**Residual risk:** Policy misconfiguration by the operator; no multi-user authn yet.

### 2. SSRF (Server-Side Request Forgery)

**Threat:** Target hostname resolves to loopback, RFC1918, link-local (e.g. `169.254.169.254`), or other reserved addresses; application becomes a proxy into internal systems.

**Mitigations (Day 1):**
- Reject IP literals as assessment targets
- Live HTTP disabled by default
- Preflight resolution + IP classification when live HTTP is enabled
- `trust_env=False` so environment proxies are not silently used
- No automatic redirect following

**Mitigations (v1.0):** connection pinning (`app/core/pinning.py`) — every live connection (HTTP, TLS, ports) goes to an IP that was validated in the same step, with the original Host header and SNI. Redirects are followed manually, each hop re-authorized and re-pinned.

**Residual risk:** an authorized domain that genuinely points at a private address is skipped with a note rather than scanned.

### 3. DNS rebinding

**Threat:** First resolution returns a public IP (passes check); subsequent resolution during TCP connect returns a private IP.

**Mitigations (Day 1):**
- Document incomplete connection pinning
- Default-disable live HTTP
- Fixture mode for HTTP evidence demos

**Status (v1.0): mitigated.** Resolution and validation happen once; the socket connects to the validated IP, so a second resolution cannot change the destination. Regression tests use a rebinding resolver that returns a public then a private address (GitHub issue #3).

### 4. Malicious external responses

**Threat:** Oversized bodies, hostile header values, unexpected redirects, slowloris-style delays.

**Mitigations (Day 1):**
- Bounded timeouts
- Bounded response bytes read
- Header values truncated in evidence
- Redirects recorded; v1.0 follows at most 5, re-authorizing and re-pinning each hop
- Streaming reads capped at `MAX_RESPONSE_BYTES` (issue #2); malformed `Location` headers recorded, not fatal (issue #6)
- TLS verification enabled

**Residual risk:** Parser differentials and future HTML/JS collectors increase exposure.

### 5. Resource exhaustion

**Threat:** Many concurrent assessments exhaust CPU/FD/DNS/HTTP capacity.

**Mitigations (Day 1):**
- Conservative timeout defaults
- `MAX_CONCURRENT_COLLECTIONS` setting (bound reserved for future worker pool)
- Localhost binding default

- v1.0: one running scan per target and a global cap on concurrent scans (409 `already_running`, 429 `busy`)

**Residual risk:** No per-client rate limiter.

### 6. Sensitive information exposure

**Threat:** `.env`, SQLite DB, logs, or evidence containing secrets leak via git or world-readable files.

**Mitigations (Day 1):**
- `.gitignore` excludes `.env`, DBs, caches, venv
- `.env.example` has safe defaults only
- No hardcoded secrets
- Localhost default bind

**Residual risk:** Operator may force-add sensitive files; no encryption-at-rest.

### 7. Future AI prompt injection risks

**Threat:** Malicious DNS TXT / HTTP header / page content is later retrieved into an LLM prompt, causing the copilot to invent findings or exfiltrate context.

**Mitigations (Day 1 — design only):**
- Intelligence package reserved with explicit `ai_enabled=False`
- Evidence kinds distinguish observed vs hypothesis
- Interface docs require citation of evidence IDs and untrusted-content handling

**Residual risk:** Must be engineered before any copilot ships (sandboxing, allowlisted tools, output validation).

## Out of scope for Day 1

- Intrusive exploitation / credential attacks / brute force
- Authenticated multi-user tenancy
- Production internet exposure
- Automatic public cloud deployment
