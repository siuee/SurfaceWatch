# SurfaceWatch Threat Model (Day 1)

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

**Residual risk:** DNS rebinding between preflight and connect; connection pinning incomplete. Keep `ENABLE_LIVE_HTTP=false` until pinned transport lands.

### 3. DNS rebinding

**Threat:** First resolution returns a public IP (passes check); subsequent resolution during TCP connect returns a private IP.

**Mitigations (Day 1):**
- Document incomplete connection pinning
- Default-disable live HTTP
- Fixture mode for HTTP evidence demos

**Residual risk:** Open until custom transport connects to validated addresses with Host header pinning and TOCTOU minimization.

### 4. Malicious external responses

**Threat:** Oversized bodies, hostile header values, unexpected redirects, slowloris-style delays.

**Mitigations (Day 1):**
- Bounded timeouts
- Bounded response bytes read
- Header values truncated in evidence
- Redirects recorded, not followed
- TLS verification enabled

**Residual risk:** Parser differentials and future HTML/JS collectors increase exposure.

### 5. Resource exhaustion

**Threat:** Many concurrent assessments exhaust CPU/FD/DNS/HTTP capacity.

**Mitigations (Day 1):**
- Conservative timeout defaults
- `MAX_CONCURRENT_COLLECTIONS` setting (bound reserved for future worker pool)
- Localhost binding default

**Residual risk:** No global rate limiter or queue yet.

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
