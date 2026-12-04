# SurfaceWatch Day 1 — Master Engineering Report

**Date:** 2026-05-04  
**Author:** Principal cybersecurity software engineering session (Cursor agent)  
**Status:** Day 1 complete — tests green, migration applied, API verified locally

---

## 1. Executive summary

SurfaceWatch Day 1 is implemented as a localhost FastAPI service that:

1. Refuses to assess anything unless the hostname is explicitly authorized.
2. Collects DNS intelligence into normalized evidence records.
3. Demonstrates HTTP security-header analysis via controlled fixtures (live HTTP off by default).
4. Persists historical assessments in SQLite without overwriting prior evidence.
5. Exposes a documented REST API and a comprehensive automated test suite.

**Actual verification results (not fabricated):**

| Check | Result |
|---|---|
| Alembic `upgrade head` | Success — created `data/surfacewatch.db` |
| Pytest | **56 passed**, 0 failed |
| Coverage (`--cov=app`) | **88%** statement coverage |
| Uvicorn start on `127.0.0.1:8000` | Success |
| `GET /health` | HTTP 200 |
| `GET /docs` | HTTP 200 |
| OpenAPI paths | All required Day 1 routes present |

---

## 2. Implementation plan (what we set out to build)

### Architecture principles

- **Modular packages** with clear seams: routes ≠ collectors ≠ models ≠ authz.
- **Authorize before collect** — never discover-then-hope.
- **Epistemic honesty** — missing data is `MISSING`, not “critical vulnerability.”
- **Deny by default** — empty `AUTHORIZED_DOMAINS` authorizes nothing.
- **Live HTTP gated** — incomplete connection pinning means the safe default is off.

### Intended file structure (delivered)

```text
SurfaceWatch/
  app/
    main.py
    api/routes/       health, assessments, assets
    core/             config, domain, authorization, destination_safety, logging
    collectors/       dns, http_security
    database/         models, session, base
    schemas/          pydantic contracts
    services/         assessment, evidence, findings
    intelligence/     reserved interfaces only
  alembic/versions/   0001_initial_schema
  tests/              isolated DB + mocked network
  docs/               architecture, threat-model, roadmap, this report
  data/               sqlite (gitignored contents)
  .env.example
  README.md
```

---

## 3. Cybersecurity concepts taught by this codebase

### 3.1 Authorization scope ≠ discovery

Finding a CNAME or A record is **inventory evidence**. It must not silently authorize new destinations. This prevents “scan creep,” a common failure mode in homemade scanners.

### 3.2 Hostname normalization as a security control

Attackers (and bugs) bypass naive allowlists with:

- `Example.COM.` trailing dots / case
- `http://example.com/path` URL smuggling
- `user:pass@host` credential embedding
- IP literals (`127.0.0.1`, `169.254.169.254`)
- Unicode lookalikes

`app/core/domain.py` rejects these before authorization.

### 3.3 SSRF and why “resolve then request” is insufficient

SSRF lets your server become a proxy into loopback, RFC1918, and cloud metadata.  
A separate DNS lookup followed by an unpinned HTTP request is vulnerable to **DNS rebinding** (TOCTOU): public IP at check time, private IP at connect time.

Day 1 response:

- Reject IP literals
- Classify private/loopback/link-local/reserved addresses
- Disable live HTTP by default
- Document incomplete connection pinning as an **unresolved** issue

### 3.4 Evidence vs vulnerability

Absent `X-Frame-Options` is a **contextual observation**. CSP `frame-ancestors` may already mitigate clickjacking. Treating every missing header as a confirmed exploit trains analysts badly and pollutes risk scores.

Observation kinds:

| Kind | Meaning |
|---|---|
| `observed` | Directly measured |
| `derived` | Computed from observations |
| `hypothesis` | Unverified possibility |
| `missing` | Expected info absent |
| `error` | Collection failure |

### 3.5 Historical snapshots enable change detection

Overwriting “current state” destroys forensics. Each assessment appends evidence rows. Future change detection diffs fingerprints across assessments.

### 3.6 Future AI is a prompt-injection surface

Hostile DNS TXT / HTTP headers can later poison a copilot. Day 1 reserves interfaces and keeps `ai_enabled=False`. Any future LLM must cite evidence IDs and treat retrieved content as untrusted.

---

## 4. Major components explained

### `app/core/config.py`

Validated settings via `pydantic-settings`. Safe defaults: localhost bind, live HTTP off, empty authorized domains parsed from comma-separated env.

### `app/core/domain.py` + `authorization.py`

Normalize → validate → exact-match authorize. Optional subdomain policy only when `ALLOW_SUBDOMAINS=true`.

### `app/core/destination_safety.py`

IP classification and redirect policy helper. Redirects are **never** auto-followed in Day 1 collectors.

### `app/collectors/dns.py`

Queries A/AAAA/MX/NS/TXT/CNAME through dnspython. Distinguishes NXDOMAIN, NoAnswer, timeout, resolver failure.

### `app/collectors/http_security.py`

Analyzes status, HTTPS availability, Server, HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy. Fixture mode for safe demos; live mode requires config flag + preflight.

### `app/services/evidence.py`

Central fingerprinting (SHA-256 over canonical JSON) and UTC timestamps.

### `app/services/assessment.py`

Orchestrates: authorize → upsert asset → run collectors → persist evidence → derive contextual findings → set assessment status (`completed` / `completed_with_errors`).

### `app/database/models.py`

Assets, Assessments, Evidence, Findings, FindingEvidence — schema ready for correlation and remediation verification later.

### `app/intelligence/interfaces.py`

Protocols only. No model calls. Honest documentation of non-implementation.

### API (`app/api/routes/*`)

| Method | Path |
|---|---|
| GET | `/` |
| GET | `/health` |
| POST | `/api/v1/assessments` |
| GET | `/api/v1/assessments` |
| GET | `/api/v1/assessments/{id}` |
| GET | `/api/v1/assessments/{id}/evidence` |
| GET | `/api/v1/assets` |
| GET | `/api/v1/assets/{id}` |

---

## 5. Files created or modified

### Created (application)

- `app/__init__.py`, `app/main.py`
- `app/api/**`
- `app/core/**`
- `app/collectors/**`
- `app/database/**`
- `app/schemas/**`
- `app/services/**`
- `app/intelligence/**`

### Created (ops / docs / tests)

- `alembic.ini`, `alembic/env.py`, `alembic/script.py.mako`
- `alembic/versions/0001_initial_schema.py`
- `tests/conftest.py` + 8 test modules
- `docs/architecture.md`, `docs/threat-model.md`, `docs/roadmap.md`, `docs/DAY1_ENGINEERING_REPORT.md`
- `README.md`, `.env.example`, `.gitignore`, `pytest.ini`, `data/.gitkeep`

### Modified

- `requirements.txt` — added SQLAlchemy, Alembic, pytest-cov, pydantic-settings, coverage, Mako, etc.

### Preserved

- Existing `.venv` virtual environment
- Existing git repository (no push; no commit unless you ask)

---

## 6. Actual test results

```text
56 passed in ~0.75s
Coverage: 88% of app package statements
```

Covered controls include:

- Valid / invalid domain normalization
- Unauthorized + lookalike rejection
- Explicit subdomain policy
- Restricted IP classification
- Redirect non-follow policy
- Live HTTP disabled by default
- DNS timeout / NXDOMAIN paths (mocked)
- HTTP fixture + error paths (mocked)
- Evidence normalization + fingerprints
- DB persistence + historical preservation
- API validation / 403 / response shape / `/docs`

Tests use in-memory SQLite and mocks — they do **not** send traffic to the public internet.

---

## 7. Unresolved security issues (honest)

1. **DNS rebinding TOCTOU** — live HTTP lacks connection-level IP pinning.
2. **No API authentication** — anyone local can call the API.
3. **No at-rest encryption** for SQLite.
4. **No global rate limit / job queue enforcement** yet.
5. **Operator misconfiguration** of `AUTHORIZED_DOMAINS` remains possible.
6. **AI prompt injection** — deferred, but must be designed before any copilot.

These are listed because Day 1 refuses to claim untested controls are production-ready.

---

## 8. Exact Windows PowerShell commands

```powershell
cd C:\Users\sudip\projects\SurfaceWatch
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env — set AUTHORIZED_DOMAINS to hosts you own/are allowed to test
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another PowerShell window:

```powershell
# Health
Invoke-RestMethod http://127.0.0.1:8000/health

# DNS-only assessment (domain must be in AUTHORIZED_DOMAINS)
Invoke-RestMethod -Method POST -Uri http://127.0.0.1:8000/api/v1/assessments `
  -ContentType "application/json" `
  -Body '{"domain":"example.com","mode":"dns_only"}'

# Swagger UI
Start-Process http://127.0.0.1:8000/docs
```

Run tests:

```powershell
cd C:\Users\sudip\projects\SurfaceWatch
.\.venv\Scripts\Activate.ps1
pytest --cov=app --cov-report=term-missing
```

---

## 9. What to do when you wake up

1. Read `README.md` then `docs/threat-model.md`.
2. Set real `AUTHORIZED_DOMAINS` in `.env` for assets you are allowed to assess.
3. Keep `ENABLE_LIVE_HTTP=false` until Day 4–7 pinning work.
4. Browse http://127.0.0.1:8000/docs after starting uvicorn.
5. Optionally ask for a git commit when you are ready — none was created automatically beyond the empty repo state you already had.

---

## 10. Bottom line

Day 1 delivers a **security-first evidence platform skeleton**: authorization gates, honest evidence semantics, durable history, tested API, and an explicit roadmap — without pretending AI, live-safe HTTP pinning, or production hardening are finished.
