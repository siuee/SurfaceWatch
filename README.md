# SurfaceWatch

> **Status: in progress.** SurfaceWatch is under active development. Features may change, and it should only be pointed at domains you own or are explicitly authorized to assess.

<p align="center">
  <a href="https://github.com/siuee/SurfaceWatch/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/siuee/SurfaceWatch/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%20%7C%203.13-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React%2019-20232A?logo=react&logoColor=61DAFB">
  <img alt="Tailwind" src="https://img.shields.io/badge/Tailwind%20v4-0F172A?logo=tailwindcss&logoColor=38BDF8">
  <img alt="Authorized use only" src="https://img.shields.io/badge/scanning-authorized%20targets%20only-d946ef">
</p>

**Attack surface intelligence for domains you own.** SurfaceWatch maps the public footprint of an authorized domain (DNS, subdomains from certificate transparency, web services, TLS, exposed files and optional ports) and turns what it observes into prioritized, explainable findings with a 0–100 risk score, an A–F grade, history and diffs. Use it from an animated web dashboard or from the command line.

![Dashboard home](docs/screenshots/home.png)

> **Authorized use only.** Only scan systems you own or have explicit written permission to assess. SurfaceWatch is deny-by-default: nothing can be scanned until it is listed in `AUTHORIZED_DOMAINS`, every scan needs an explicit "I am authorized" confirmation, and all live connections are pinned to validated public IP addresses. A built-in, deliberately vulnerable **practice lab** lets you try everything safely on your own machine.

## Highlights

| Area | What it does |
|---|---|
| DNS intelligence | A, AAAA, MX, NS, TXT, CNAME, CAA, SOA, DMARC; SPF and DMARC posture findings |
| Subdomain discovery | Certificate transparency (crt.sh) + common names; out-of-scope names are inventoried, never scanned |
| Web checks | Security headers, cookies (Secure/HttpOnly/SameSite), CORS reflection, HTTP→HTTPS redirect, `.git/`, `.env`, `server-status`, `.DS_Store`, `security.txt` |
| Tech fingerprinting | Server, frameworks, CMS and JS libraries with versions; outdated versions flagged as *hypothesis* |
| TLS analysis | Expiry, trust chain, hostname match, self-signed, legacy protocol versions, key type/size |
| Port scan (opt-in) | TCP connect scan of ~28 risky service ports (databases, RDP, SMB, Redis...) |
| Risk scoring | 0–100 score and A–F grade; each finding has evidence, impact, remediation, references and a confidence label (*observed*, *contextual*, *hypothesis*) |
| History | Every scan stored in SQLite; finding lifecycle (open → resolved → reopened) and scan-to-scan diffs |
| Reports | JSON, Markdown and self-contained HTML |
| Interfaces | Animated React dashboard with live progress (SSE), rich CLI, REST API with Swagger docs |

## Screenshots

| Live scan (radar + streaming events) | Results (risk gauge + severity) |
|---|---|
| ![Scanning](docs/screenshots/scanning.png) | ![Results](docs/screenshots/results.png) |

| Attack surface map | Finding detail |
|---|---|
| ![Map](docs/screenshots/map.png) | ![Finding](docs/screenshots/finding-detail.png) |

![History](docs/screenshots/history.png)

## Quick start

Requires Python 3.11+. Node.js is **not** needed to run the dashboard; the built files ship in `app/static`.

```bash
git clone https://github.com/siuee/surfacewatch.git
cd surfacewatch
python -m venv .venv
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
pip install -e .                   # installs the `surfacewatch` command
cp .env.example .env               # Windows: Copy-Item .env.example .env
```

### Try it safely in 30 seconds

```bash
surfacewatch demo                  # starts the vulnerable lab and scans it in the terminal
surfacewatch serve --lab           # dashboard at http://127.0.0.1:8000, scan "localhost"
```

`--lab` starts a deliberately vulnerable server on your own machine (HTTP 8088 / HTTPS 8443) with an outdated stack banner, insecure cookies, reflected CORS, a fake exposed `.git` and `.env`, and a short-lived self-signed certificate. Scanning `localhost` in the dashboard targets this lab only.

### Scan a domain you own

1. Edit `.env`:

   ```env
   AUTHORIZED_DOMAINS=example.com
   ALLOW_SUBDOMAINS=true        # also allow *.example.com
   ENABLE_LIVE_HTTP=true        # web, TLS and port checks (otherwise DNS-only)
   ```

2. Run the dashboard (`surfacewatch serve`) or the CLI:

   ```bash
   surfacewatch scan example.com --yes                 # --yes confirms you are authorized
   surfacewatch scan example.com --yes --ports         # include the TCP port scan
   surfacewatch scan example.com --yes --format html -o report.html
   surfacewatch scan example.com --yes --fail-on high  # exit code 2 for CI gates
   surfacewatch history
   surfacewatch show <scan-id> --format md
   ```

For a public practice target, [scanme.nmap.org](http://scanme.nmap.org) is explicitly provided by the Nmap project for light testing.

## Configuration

All settings are environment variables (or `.env`). Defaults are safe.

| Variable | Default | Meaning |
|---|---|---|
| `AUTHORIZED_DOMAINS` | *(empty = nothing)* | Comma-separated hostnames you may scan (exact match) |
| `ALLOW_SUBDOMAINS` | `false` | Listed apex also authorizes its subdomains |
| `ENABLE_LIVE_HTTP` | `false` | Allow live web, TLS and port checks; otherwise DNS-only |
| `ENABLE_CT_LOGS` | `true` | Passive subdomain discovery via crt.sh |
| `MAX_SUBDOMAINS` | `25` | Cap on discovered subdomains |
| `ALLOW_PORT_SCAN` | `true` | Allow the opt-in port scan (each scan must still request it) |
| `ENABLE_LAB_TARGET` | `false` | Allow scanning `localhost` (set by `serve --lab` / `demo`) |
| `LAB_HTTP_PORT` / `LAB_HTTPS_PORT` | `8088` / `8443` | Lab ports |
| `SCAN_TIMEOUT_SECONDS` | `5.0` | Per-connection timeout |
| `MAX_RESPONSE_BYTES` | `65536` | Max bytes read from any response |
| `DATABASE_URL` | `sqlite:///./data/surfacewatch.db` | Storage |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | API bind address |

## REST API

Interactive docs at `http://127.0.0.1:8000/docs`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v2/scope` | Authorized domains and enabled capabilities |
| `POST` | `/api/v2/scans` | Start a scan: `{"domain": "example.com", "authorized": true, "options": {...}}` |
| `GET` | `/api/v2/scans` | List scans |
| `GET` | `/api/v2/scans/{id}` | Full result (findings, inventory, notes) |
| `GET` | `/api/v2/scans/{id}/events` | Live progress as Server-Sent Events |
| `GET` | `/api/v2/scans/{id}/report.{json,md,html}` | Report (`?download=true` to save) |
| `DELETE` | `/api/v2/scans/{id}` | Delete a scan |
| `GET` | `/api/v2/diff?base=..&compare=..` | New / resolved / unchanged findings between two scans |
| `GET` | `/api/v2/assets/{host}/findings` | Finding lifecycle for one host |

Errors use stable codes: `authorization_required` (400), `out_of_scope` (403), `invalid_target` (422), `already_running` (409), `busy` (429).

## How it stays safe

- **Deny by default.** Empty `AUTHORIZED_DOMAINS` authorizes nothing; IP literals, URLs and lookalike domains are rejected.
- **Explicit consent.** Each scan requires `authorized: true` (dashboard checkbox, CLI `--yes`).
- **Connection pinning.** Every hostname is resolved once, every address is checked against private, loopback, link-local, metadata and reserved ranges, and the connection goes to that exact IP with the original Host/SNI. DNS rebinding cannot redirect a scan into your network.
- **Redirects** are followed manually (max 5), each hop re-authorized and re-pinned; out-of-scope hops are recorded, not followed.
- **Bounded I/O.** Response bodies are streamed and capped; timeouts on every socket.
- **Discovery never expands scope.** Subdomains outside the authorization list are inventoried only.
- **Non-intrusive.** Only GET/HEAD requests and TCP connects; no exploitation, brute force or credential testing.
- **Local by default.** The API binds to 127.0.0.1 and sends strict security headers including a CSP.

See [docs/threat-model.md](docs/threat-model.md) for the full model and [SECURITY.md](SECURITY.md) for responsible use and reporting vulnerabilities in SurfaceWatch itself.

## Architecture

```text
             Dashboard (React, motion)        CLI (rich)
                        \                       /
                    FastAPI /api/v2  ──  ScanManager (threads, SSE events)
                                    │
                               ScanEngine
      ┌────────────┬────────────┬───────────┬──────────┬─────────┐
   scope.py     dns_intel   subdomains     web.py     tls.py   ports.py
 (authorize)   (dnspython)  (crt.sh+wl)  (httpx, pinned)        (TCP)
                                    │
                         risk.py (score, grade, confidence)
                                    │
                 ScanStore (SQLite: scan_runs + assets/findings lifecycle)
                                    │
                       reports.py (JSON / Markdown / HTML)
```

```text
app/
  api/routes/     health, v2 scans
  collectors/     dns, dns_intel, subdomains, web, fingerprint, tls, ports, http_security
  core/           config, authorization, domain, destination_safety, pinning
  services/       scope, scan_engine, scan_manager, scan_store, risk, reports
  lab.py          deliberately vulnerable local lab
  cli.py          `surfacewatch` command
  static/         built dashboard
web/              dashboard source (Vite + React 19 + Tailwind v4 + motion)
alembic/          migrations (0001 initial, 0002 scan_runs)
tests/            pytest suite (network fully mocked, plus real local-lab integration)
```

More detail in [docs/architecture.md](docs/architecture.md).

## Development

```bash
pip install -r requirements-dev.txt
pytest                                   # ~200 backend tests

cd web
npm ci
npm run dev                              # dashboard on :5173, proxies /api to :8000
npm test                                 # vitest unit/component tests
npm run build                            # type-check and build into ../app/static
npx playwright install chromium && npm run e2e   # end-to-end against the local lab
```

Database migrations: `alembic upgrade head` (the app also creates missing tables on start).

## Testing approach

- Unit tests for every collector with mocked DNS, HTTP and sockets, including hostile inputs: malformed `Location` headers, oversized bodies, DNS rebinding resolvers, private/metadata IPs, redirect loops and out-of-scope redirects.
- Regression tests for each bug found during development (GitHub issues #1–#6).
- Integration tests that scan the real local lab over HTTP and HTTPS.
- API tests for authorization, validation, concurrency limits, SSE replay, reports and diffs.
- Frontend unit/component tests (vitest + Testing Library) and Playwright end-to-end tests covering a full scan, filters and history.
- CI runs all of the above on every push and pull request.

## Limitations

- Passive subdomain discovery depends on crt.sh availability.
- Outdated-version findings are hypotheses based on banners; confirm before acting.
- No multi-user authentication; keep the API on localhost.
- No CVE/EPSS enrichment yet; see [docs/roadmap.md](docs/roadmap.md).

## License

Intended as an open-source portfolio project. Add an SPDX license file before public distribution.
