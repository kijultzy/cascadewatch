# CascadeWatch — Cloud & AI Outage & Dependency Blast-Radius Radar

[![CI](https://github.com/kijultzy/cascadewatch/actions/workflows/ci.yml/badge.svg)](https://github.com/kijultzy/cascadewatch/actions/workflows/ci.yml)
![Python 3.9+ / 3.11+](https://img.shields.io/badge/python-3.9%2B%20%7C%203.11%2B-3776ab)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-0%20packages-10b981)
![RAM Target: <256MB](https://img.shields.io/badge/RAM%20limit-%3C256MB-0ea5e9)
![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)

**CascadeWatch** is a zero-dependency real-time reliability radar built on **Python stdlib + SQLite WAL + Server-Sent Events (SSE)**. It aggregates live incident telemetry from 8 core Cloud, Developer, and AI Infrastructure providers, correlates cross-provider cascade clusters within a 90-minute sliding window, computes weighted **Dependency Blast-Radius** scores across 6 production workload archetypes, and generates actionable **AI Gateway Failover** recommendations—all under a strict `< 256MB RAM` budget.

---

## Why CascadeWatch?

Modern production stacks sit on deep multi-vendor dependency chains (`Cloudflare -> Vercel / DigitalOcean -> Supabase -> GitHub / npm -> OpenAI / Anthropic`). During simultaneous multi-provider degradations or cascading outages:

- **Status pages are siloed:** Engineers check 8+ tabs manually with no correlation across vendors.
- **Retry storms amplify failure:** Gateways keep hammering degraded LLM endpoints instead of triggering clean failover.
- **Impact is unclear:** A minor degradation on one layer may be harmless for one workload or catastrophic for another.

CascadeWatch turns raw upstream status feeds into immediate operational posture, failover guidance, and empirical 30-day MTTR telemetry.

---

## Architecture

```mermaid
flowchart LR
    Sources["8 Verified Public Status Feeds ($0 API Cost)"] -->|"safe_fetch (HTTPS allowlist, Anti-SSRF DNS check, ETag)"| Ingestor["Ingestor ThreadPool (4 workers + Backoff)"]
    Ingestor -->|"Serial WAL writes & Idempotent Dedup"| DB[("SQLite WAL + Auto-Pruning")]
    DB --> Analytics["Blast-Radius DAG & 90m Cascade Correlation"]
    Ingestor -->|"Cycle event"| SSE["SSE Broker (Heartbeat 20s, Max 100 clients)"]
    Analytics --> HTTP["ThreadingHTTPServer + Rate Limiter + CSP"]
    SSE --> HTTP
    HTTP -->|"JSON + text/event-stream"| UI["Vanilla HTML/CSS/JS Dashboard"]
```

---

## Verified Public Real-Time Data Sources ($0 API Cost)

| Provider | Layer | Official Feed Endpoints | Conditional Cache |
| :--- | :--- | :--- | :---: |
| **OpenAI** | AI Inference | `https://status.openai.com/api/v2/{summary,incidents}.json` | Supported |
| **Anthropic** | AI Inference | `https://status.claude.com/api/v2/{summary,incidents}.json` | ETag |
| **Cloudflare** | Edge & DNS | `https://www.cloudflarestatus.com/api/v2/{summary,incidents}.json` | ETag |
| **GitHub** | Dev & CI/CD | `https://www.githubstatus.com/api/v2/{summary,incidents}.json` | ETag |
| **Vercel** | Hosting & Edge | `https://www.vercel-status.com/api/v2/{summary,incidents}.json` | ETag |
| **Supabase** | Data & Auth | `https://status.supabase.com/api/v2/{summary,incidents}.json` | Supported |
| **DigitalOcean** | Cloud Compute | `https://status.digitalocean.com/api/v2/{summary,incidents}.json` | ETag |
| **npm** | Build Supply Chain | `https://status.npmjs.org/api/v2/{summary,incidents}.json` | ETag |

---

## Quick Start (Local)

```bash
# 1. Run a single live ingestion cycle into local SQLite WAL
python3 -m src.cli once

# 2. Inspect SQLite WAL health and stored record counts
python3 -m src.cli health

# 3. Start the HTTP + SSE server and scheduled background ingestor
python3 -m src.cli start
# Open http://127.0.0.1:8090

# 4. Run full automated test suite (unit, storage, API, security, SSE)
python3 -m unittest discover -s tests -v
```

---

## API & CLI Reference

### CLI Commands (`python3 -m src.cli <command>`)
- `start` — Starts HTTP/SSE server and background polling loop.
- `once` — Runs 1 live ingestion cycle, outputs compact JSON summary, and exits `0`.
- `health` — Verifies SQLite WAL connection, row counts, and latest poll timestamp.
- `prune` — Manually executes retention pruning (`RETENTION_DAYS`, `MAX_INCIDENTS`, `MAX_TRANSITIONS`).

### HTTP Endpoints
| Method & Path | Description |
| :--- | :--- |
| `GET /` | Vanilla HTML/CSS/JS live radar dashboard |
| `GET /health` | SQLite WAL status, table counts, active SSE client count |
| `GET /api/overview` | Full snapshot: 8 providers, 30d MTTR, 6 blast-radius workloads, AI gateway advice, cascade clusters |
| `GET /api/providers` | Detailed provider health and degraded components |
| `GET /api/incidents` | Filterable incident list (`provider`, `status`, `impact`, `q`, `limit`, `offset`) |
| `GET /api/transitions` | Deduplicated provider & incident state transition timeline |
| `GET /api/blast-radius` | Live or What-If simulation (`?simulate=cloudflare:major,openai:critical`) |
| `GET /api/stream` | Real-time SSE stream (`snapshot`, `update`, 20s `: keep-alive` heartbeat) |
| `POST /api/admin/ingest` | Manual live poll trigger (requires `Authorization: Bearer <ADMIN_TOKEN>`) |
| `POST /api/admin/prune` | Manual retention prune trigger (requires `Authorization: Bearer <ADMIN_TOKEN>`) |

---

## Security Model

- **Anti-SSRF Guard (`safe_fetch`):** Strictly allows `https://` to explicit `ALLOWED_HOSTS`, rejects embedded URL credentials, resolves DNS and blocks loopback, RFC1918, link-local (`169.254.0.0/16`), multicast, and IPv6 private ranges, re-validates every HTTP redirect hop, and enforces a 10s timeout + 5MB response ceiling.
- **Strict Headers & XSS-Free UI:** All responses include `Content-Security-Policy: default-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. Frontend DOM rendering uses `textContent` exclusively (zero `innerHTML`).
- **Bounded Rate Limiter:** Per-IP sliding window backed by an `OrderedDict` capped at `10,000` keys with automatic expired-entry eviction, returning `429` + `Retry-After`.
- **Fail-Closed Admin Auth:** Constant-time `hmac.compare_digest` Bearer check; empty `ADMIN_TOKEN` disables admin endpoints (`503`).

---

## Deploy to VPS + HTTPS Domain (Non-Destructive)

Designed to coexist safely alongside existing sites on a Linux VPS (`systemd` `MemoryMax=256M` + Nginx + Certbot):

```bash
sudo DOMAIN=radar.yourdomain.com APP_PORT=8090 bash deploy/install-vps.sh
sudo certbot --nginx -d "radar.yourdomain.com"
```

An optional `deploy/Caddyfile.example` is also included if your VPS uses Caddy instead of Nginx.
