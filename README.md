# SurfaceWatch

**Intelligent Cyber Exposure and Threat Intelligence Platform — Day 1**

SurfaceWatch is an open-source portfolio platform for **authorized** external attack-surface evidence collection, durable storage, and explainable security observations. Day 1 prioritizes security engineering boundaries over feature breadth: deny-by-default authorization, SSRF-aware networking, normalized evidence, and honest uncertainty labeling.

> Live HTTP assessment is **disabled by default**. Do not enable it until you understand destination controls and have explicit authorization for every target.

## Problem statement

Security teams drown in disconnected scanner output. Missing headers are often treated as critical vulnerabilities; DNS discoveries silently expand scan scope; and automation can become an SSRF gadget against internal networks. SurfaceWatch starts from the opposite posture: **collect less, authorize first, persist evidence, and label confidence**.

## Product vision

Long-term, SurfaceWatch aims to provide:

- Authorized external attack surface assessment
- Digital asset inventory and infrastructure knowledge graphs
- Evidence correlation and historical change detection
- CVE / CVSS / EPSS / CISA KEV enrichment
- Intelligent prioritization and remediation verification
- What-if remediation simulation
- Evidence-grounded AI cybersecurity copilot
- Professional reporting and analyst feedback loops

Day 1 implements only the secure foundation required to collect and store trustworthy evidence.

## Intended users

- Security engineers building portfolio-quality tooling
- Students learning defensive assessment architecture
- Analysts who need explainable, authorization-scoped inventory

## Implemented features (Day 1)

- FastAPI service bound to localhost by default
- Validated configuration via environment / `.env`
- Strict hostname normalization and authorization
- DNS collector (A, AAAA, MX, NS, TXT, CNAME)
- HTTP security header collector (fixture mode + gated live)
- SQLite persistence (assets, assessments, evidence, findings)
- Alembic initial migration
- REST API with Swagger UI at `/docs`
- Pytest suite with temp DB and mocked network I/O
- Architecture, threat model, and 30-day roadmap docs
- Reserved `app/intelligence` interfaces (AI **not** implemented)

## Project layout

```text
app/
  api/           # HTTP routes
  core/          # config, authz, domain, destination safety
  collectors/    # DNS + HTTP collectors
  database/      # SQLAlchemy models + session
  schemas/       # Pydantic schemas
  services/      # assessment + evidence + findings
  intelligence/  # future interfaces only
  main.py        # ASGI entrypoint
alembic/         # migrations
tests/           # automated tests
docs/            # architecture, threat model, roadmap
data/            # local SQLite files (gitignored)
```

## Installation (Windows PowerShell)

```powershell
cd C:\Users\sudip\projects\SurfaceWatch
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set explicit authorizations, for example:

```env
AUTHORIZED_DOMAINS=example.com,www.example.com
ALLOW_SUBDOMAINS=false
ENABLE_LIVE_HTTP=false
```

## Database setup

```powershell
.\.venv\Scripts\Activate.ps1
alembic upgrade head
```

This creates `data/surfacewatch.db` (path from `DATABASE_URL`).

## Run the API

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- API root: http://127.0.0.1:8000/
- Health: http://127.0.0.1:8000/health
- Swagger UI: http://127.0.0.1:8000/docs

## API usage

Create a DNS-only assessment (requires authorized domain):

```powershell
Invoke-RestMethod -Method POST -Uri http://127.0.0.1:8000/api/v1/assessments `
  -ContentType "application/json" `
  -Body '{"domain":"example.com","mode":"dns_only"}'
```

Modes:

| Mode | Behavior |
|---|---|
| `dns_only` | DNS collector only |
| `dns_and_http_fixture` | DNS + controlled HTTP fixture (no network HTTP) |
| `dns_and_live_http` | DNS + live HTTP **only if** `ENABLE_LIVE_HTTP=true` |

Other endpoints:

- `GET /api/v1/assessments`
- `GET /api/v1/assessments/{id}`
- `GET /api/v1/assessments/{id}/evidence`
- `GET /api/v1/assets`
- `GET /api/v1/assets/{id}`

## Security and authorization requirements

1. Set `AUTHORIZED_DOMAINS` explicitly — empty means **nothing** is allowed.
2. Subdomains are denied unless `ALLOW_SUBDOMAINS=true` and an apex is listed.
3. Hostnames only — no URLs, paths, credentials, or IP literals.
4. Keep `ENABLE_LIVE_HTTP=false` until connection-level destination pinning is complete.
5. Assess only systems you are authorized to test.
6. Certificate verification stays enabled; redirects are not followed automatically.

## Testing

```powershell
.\.venv\Scripts\Activate.ps1
pytest --cov=app --cov-report=term-missing
```

Tests use isolated in-memory SQLite and mocked DNS/HTTP. They must never send traffic to external infrastructure.

## Known limitations

- Live HTTP connection pinning is **incomplete** (DNS rebinding residual risk)
- No advanced risk scoring / CVE enrichment yet
- No frontend, no cloud deploy, no AI copilot
- No multi-user authentication
- DNS discoveries do not expand authorization scope (by design)
- Concurrent assessment worker pool not fully enforced yet

## Unresolved security issues (explicit)

1. **DNS rebinding TOCTOU** for live HTTP without pinned sockets
2. **No operator authentication** on the local API
3. **SQLite at-rest encryption** not implemented
4. **Global API rate limiting** not implemented
5. **Proxy bypass completeness** depends on keeping `trust_env=False` and never enabling system proxy helpers carelessly

## Future roadmap

See [docs/roadmap.md](docs/roadmap.md). Architecture diagrams: [docs/architecture.md](docs/architecture.md). Threat model: [docs/threat-model.md](docs/threat-model.md).

## License

Intended as an open-source portfolio project. Add an SPDX license file before public distribution.
