# SurfaceWatch Architecture (Day 1)

## Purpose

SurfaceWatch transforms authorized external security evidence into durable, explainable records. Day 1 focuses on secure collection boundaries, persistence, and API access — not AI, exploitation, or public deployment.

## Component responsibilities

| Package | Responsibility |
|---|---|
| `app/api` | HTTP routes, status codes, request/response schemas wiring |
| `app/core` | Configuration, domain validation, authorization, destination safety |
| `app/collectors` | DNS and HTTP evidence producers (normalized output only) |
| `app/database` | SQLAlchemy models, engine/session lifecycle |
| `app/schemas` | Pydantic contracts for API and evidence objects |
| `app/services` | Assessment orchestration, evidence normalization, contextual findings |
| `app/intelligence` | Reserved interfaces for future evidence-grounded AI (not implemented) |
| `tests` | Isolated DB + mocked network regression suite |
| `docs` | Architecture, threat model, roadmap |
| `data` | Local SQLite database files (gitignored contents) |

## Request flow

```mermaid
flowchart TD
  Client[API Client] --> API[FastAPI Routes]
  API --> AuthZ[Domain Normalize + Authorize]
  AuthZ -->|deny| Reject[403/422]
  AuthZ -->|allow| Assess[Assessment Service]
  Assess --> DNS[DNS Collector]
  Assess --> HTTP{HTTP mode?}
  HTTP -->|disabled/default| Skip[Record DISABLED evidence]
  HTTP -->|fixture| Fixture[Controlled Fixture Response]
  HTTP -->|live + enabled| Safety[Destination Preflight]
  Safety --> LiveHTTP[HTTPX no-redirect verified TLS]
  DNS --> Evidence[Evidence Service]
  Fixture --> Evidence
  LiveHTTP --> Evidence
  Skip --> Evidence
  Evidence --> DB[(SQLite)]
  Evidence --> Findings[Contextual Findings]
  Findings --> DB
  Assess --> API
```

## Data model

```mermaid
erDiagram
  Asset ||--o{ Assessment : has
  Asset ||--o{ Finding : has
  Asset ||--o{ Evidence : has
  Assessment ||--o{ Evidence : captures
  Finding ||--o{ FindingEvidence : cites
  Evidence ||--o{ FindingEvidence : supports

  Asset {
    string id
    string hostname
    string authorization_scope
  }
  Assessment {
    string id
    string status
    string collection_mode
  }
  Evidence {
    string id
    string evidence_type
    string observation_kind
    string fingerprint
  }
  Finding {
    string id
    string severity
    string confidence_status
  }
```

## Security control placement

1. **Ingress validation** — `app/core/domain.py` rejects malformed hostnames.
2. **Authorization** — `app/core/authorization.py` enforce deny-by-default scope.
3. **Destination safety** — `app/core/destination_safety.py` classifies blocked IPs and documents DNS-rebinding residual risk.
4. **Collector bounds** — timeouts, max response bytes, TLS verify, no redirect follow, `trust_env=False`.
5. **Epistemic honesty** — missing headers are `ObservationKind.MISSING`, not confirmed vulns.

## Intelligence package (reserved)

`app/intelligence/interfaces.py` defines protocols for future retrievers, prioritization, remediation simulation, and a security copilot. Day 1 sets `ai_enabled=False` and does not call external AI APIs.
