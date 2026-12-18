# CascadeWatch — Execution Progress

> **Project:** `cascadewatch` (Real-Time Cloud & AI Infrastructure Outage & Dependency Blast-Radius Radar)
> **Mode:** `/oneshot-ship dry_run=true` | **Stack:** Python 3.9+ / 3.11+ stdlib (`sqlite3` WAL, `ThreadingHTTPServer`, `unittest`) | **Proxy:** Nginx + Certbot | **Target RAM:** < 256MB

## Phase Checklist

- [x] **Fase 1: Workspace Audit & 2026 Problem Research**
  - Audited existing workspace projects (`janitor.py`, `focus-center`, `net-monitor`, `wifi-scanner`, `zerohour`) — zero domain overlap.
  - Researched 2026 cascading cloud/AI infrastructure disruptions (multi-LLM simultaneous outages, edge/DNS ripple effects, retry storms, CI/CD sidecar exhaustion).
- [x] **Fase 2: Live Source Verification & Winner Lock (`cascadewatch` — 24/25)**
  - Live-tested candidate feeds (read-only, truncated stdout):
    - **Accepted (8 live Statuspage v2 / incident.io JSON feeds, HTTP 200, $0 cost, 0 bot blocks):** `openai`, `anthropic`, `cloudflare`, `github`, `vercel`, `supabase`, `digitalocean`, `npm`.
    - **Rejected:** BMKG (TLS protocol error on macOS), CISA KEV (HTTP 403), Datadog (HTTP 403).
  - Locked **Opsi #1 `cascadewatch` (24/25)** over `helioshake` (22/25) and `oss-risk-radar` (18/25).
- [x] **Fase 3: PRD & Architecture Specification (`PRD.md`)**
- [x] **Fase 4: Core Real-Time Engine, SQLite WAL, SSE Server, CLI & Vanilla UI**
  - Built zero-dependency Python stdlib modules (`src/config.py`, `src/security.py`, `src/storage.py`, `src/analytics.py`, `src/ingestor.py`, `src/server.py`, `src/cli.py`).
  - Built responsive, CSP-compliant, XSS-safe (`textContent` only) UI in `static/`.
- [x] **Fase 5: VPS Production Pack (`deploy/`) & Repository Standards**
  - Created `deploy/cascadewatch.service` (`MemoryMax=256M`, non-root hardening), `deploy/nginx.conf` (SSE `proxy_buffering off`), `deploy/Caddyfile.example`, and idempotent `deploy/install-vps.sh`.
  - Created `.gitignore`, `.env.example`, `LICENSE` (MIT 2026), `.github/workflows/ci.yml`, and `README.md`.
- [x] **Fase 6: Full Automated QA, Security Boundary Tests, Live Ingestion & UI Verification**
  - Ran `python3 -m unittest discover -s tests -v`: **20/20 passed (0 failed)**.
  - Ran live ingestion (`src.cli once`): **8/8 providers ok**, **350 live incidents stored**, **0 parse errors**.
  - Verified live UI & SSE stream on `127.0.0.1:18090` (`SSE Live`, What-If simulator, **0 JS console errors**, **0 failed network requests**), then killed server and verified port clean.
- [x] **Fase 7: Pre-Push Security Gate & Local Git Commit (`dry_run=true` stop before GitHub push)**
  - Initialized `git init -b main`, audited `git status` & staged files (0 `.env`, 0 `*.db*`, 0 private keys), and created clean local commit.
  - Stopped before `gh repo create` / `git push` per `dry_run=true`.
- [x] **Fase 8: `MASTERPLAN.md` (30-Min Daily Ritual + 90-Day Big Tech Recruiter Playbook)**
  - Authored concrete daily 30-min workflow and 90-day empirical SRE portfolio playbook in `MASTERPLAN.md`.

---

## Decision Matrix (Fase 2)

| Option | Dampak Luas | Keunikan & Rekayasa | Real-Time Velocity | Biaya VPS $0 | Daya Tarik Big Tech | Total | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **1. `cascadewatch`** (Cloud & AI Outage + Dependency Blast-Radius Radar) | 5 | 5 | 4 | 5 | 5 | **24/25** | **LOCKED #1** |
| **2. `helioshake`** (Seismic + Space Weather Fusion: USGS + EMSC + NOAA SWPC) | 4 | 4 | 5 | 5 | 4 | **22/25** | Runner-up |
| **3. `oss-risk-radar`** (Exploit Probability Radar: FIRST EPSS) | 4 | 3 | 2 | 5 | 4 | **18/25** | Rejected |

## Verified Live Public Sources ($0 API Cost)

| ID | Provider | Layer | Summary & Incidents Endpoints | Format | ETag |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `openai` | OpenAI | AI Inference | `https://status.openai.com/api/v2/{summary,incidents}.json` | incident.io v2 | No |
| `anthropic` | Anthropic | AI Inference | `https://status.claude.com/api/v2/{summary,incidents}.json` | Statuspage v2 | Yes |
| `cloudflare` | Cloudflare | Edge & DNS | `https://www.cloudflarestatus.com/api/v2/{summary,incidents}.json` | Statuspage v2 | Yes |
| `github` | GitHub | Dev & CI/CD | `https://www.githubstatus.com/api/v2/{summary,incidents}.json` | Statuspage v2 | Yes |
| `vercel` | Vercel | Hosting & Edge | `https://www.vercel-status.com/api/v2/{summary,incidents}.json` | Statuspage v2 | Yes |
| `supabase` | Supabase | Data & Auth | `https://status.supabase.com/api/v2/{summary,incidents}.json` | incident.io v2 | No |
| `digitalocean` | DigitalOcean | Cloud Compute | `https://status.digitalocean.com/api/v2/{summary,incidents}.json` | Statuspage v2 | Yes |
| `npm` | npm | Build Supply Chain | `https://status.npmjs.org/api/v2/{summary,incidents}.json` | Statuspage v2 | Yes |
