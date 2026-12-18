# PRD — CascadeWatch: Real-Time Cloud & AI Outage & Dependency Blast-Radius Radar

## 1. Latar Belakang & Masalah Nyata 2026

Pada tahun 2026, aplikasi produksi modern bergantung pada rantai infrastruktur multi-vendor yang rapat: Edge/DNS (Cloudflare) -> Hosting & Runtime (Vercel, DigitalOcean) -> Data & Auth (Supabase) -> Developer & Supply Chain (GitHub, npm) -> Inferensi AI (OpenAI, Anthropic). Pola kegagalan sepanjang 2026 menunjukkan tiga masalah struktural:

1. **Cascading Multi-Provider Outages:** Insiden bersamaan pada beberapa penyedia AI atau gangguan di lapisan edge/CI memicu efek domino di ratusan sistem hilir.
2. **Retry Storms & Blind Failover:** Tanpa sinyal terpusat lintas vendor, aplikasi terus menembak endpoint API yang terdegradasi alih-alih mengalihkan trafik ke penyedia cadangan (mis. OpenAI -> Anthropic).
3. **Status Page Terfragmentasi:** Tim engineering harus membuka 8+ tab halaman status secara manual, tanpa korelasi waktu antar-penyedia, tanpa kalkulasi dampak terhadap beban kerja spesifik (*blast radius*), dan tanpa metrik empiris MTTR lintas vendor.

**Solusi:** **CascadeWatch** menyatukan telemetry live dari 8 penyedia inti Cloud, Dev, & AI ke dalam satu engine ringan Python stdlib + SQLite WAL (< 256MB RAM) dengan deteksi klaster kaskade lintas-penyedia, kalkulator *Dependency Blast-Radius*, rekomendasi *AI Gateway Failover*, simulator *What-If*, serta streaming SSE real-time.

---

## 2. Matriks Evaluasi 3 Opsi & Sumber Data Terverifikasi

### Matriks Keputusan

| Opsi | Dampak Luas | Keunikan & Rekayasa | Real-Time Velocity | Biaya VPS $0 | Daya Tarik Big Tech | Skor |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. `cascadewatch`** (Cloud & AI Blast-Radius Radar) | 5 | 5 | 4 | 5 | 5 | **24/25** |
| **2. `helioshake`** (Seismic + Space Weather Fusion) | 4 | 4 | 5 | 5 | 4 | **22/25** |
| **3. `oss-risk-radar`** (EPSS Exploit Probability) | 4 | 3 | 2 | 5 | 4 | **18/25** |

### Sumber Data Publik Live Terverifikasi ($0 API Cost)

| ID | Provider | Lapisan | Endpoint | ETag | Interval Aman |
| :--- | :--- | :--- | :--- | :---: | :---: |
| `openai` | OpenAI | AI Inference | `https://status.openai.com/api/v2/{summary,incidents}.json` | - | 120s |
| `anthropic` | Anthropic | AI Inference | `https://status.claude.com/api/v2/{summary,incidents}.json` | Ya | 120s |
| `cloudflare` | Cloudflare | Edge & DNS | `https://www.cloudflarestatus.com/api/v2/{summary,incidents}.json` | Ya | 120s |
| `github` | GitHub | Dev & CI/CD | `https://www.githubstatus.com/api/v2/{summary,incidents}.json` | Ya | 120s |
| `vercel` | Vercel | Hosting & Edge | `https://www.vercel-status.com/api/v2/{summary,incidents}.json` | Ya | 120s |
| `supabase` | Supabase | Data & Auth | `https://status.supabase.com/api/v2/{summary,incidents}.json` | - | 120s |
| `digitalocean` | DigitalOcean | Cloud Compute | `https://status.digitalocean.com/api/v2/{summary,incidents}.json` | Ya | 120s |
| `npm` | npm | Build Supply Chain | `https://status.npmjs.org/api/v2/{summary,incidents}.json` | Ya | 120s |

---

## 3. Target Pengguna & User Flow

- **SRE / Platform Engineer / Tech Lead:** Membuka dashboard atau men-subscribe SSE `/api/stream` saat latensi aplikasi melonjak untuk melihat dalam < 3 detik penyedia mana yang terdegradasi, workload apa yang terdampak, dan apakah terjadi klaster kaskade lintas vendor.
- **AI Infrastructure Developer:** Memantau status OpenAI vs Anthropic dan membaca sinyal rekomendasi *AI Gateway Failover* otomatis untuk mengalihkan routing LLM sebelum SLA jebol.
- **Engineering Manager / Incident Commander:** Memakai **What-If Outage Simulator** untuk memodelkan skenario gangguan (mis. `cloudflare:major` + `openai:critical`) dan melihat proyeksi skor *blast radius* per workload.

---

## 4. Arsitektur Sistem

```mermaid
flowchart LR
    Feeds["8 Public Statuspage v2 / incident.io JSON Feeds"] -->|"safe_fetch (HTTPS allowlist + Anti-SSRF + ETag)"| Ingestor["Ingestor ThreadPool (4 workers + Backoff)"]
    Ingestor -->|"Serial WAL writes + Idempotent Dedup"| SQLite[("SQLite WAL + Auto-Pruning")]
    SQLite --> Analytics["Analytics Engine (Blast Radius, Failover, 90m Cascade)"]
    Ingestor -->|"Cycle delta event"| SSE["SSE Broker (Heartbeat 20s, Max 100 clients)"]
    Analytics --> Server["ThreadingHTTPServer + Security Headers + Rate Limiter"]
    SSE --> Server
    Server -->|"REST JSON + text/event-stream"| UI["Vanilla HTML/CSS/JS Dashboard (XSS-safe textContent)"]
    Server -->|"JSON API"| Clients["CLI / Scripts / External Monitors"]
```

---

## 5. Skema SQLite WAL

Seluruh koneksi mengaktifkan `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `temp_store=MEMORY`, `cache_size=-8000`, `foreign_keys=ON`.

1. **`providers`**: `provider_id` (PK), `name`, `layer`, `base_url`, `indicator`, `description`, `components_total`, `components_degraded`, `degraded_list_json`, `etag_summary`, `etag_incidents`, `last_modified_summary`, `last_modified_incidents`, `last_poll_at`, `last_ok_at`, `consecutive_failures`, `backoff_until`, `last_error`.
2. **`incidents`**: `id` (PK), `provider_id` (FK), `external_id`, `name`, `status`, `impact`, `shortlink`, `started_at`, `started_ts`, `updated_at`, `updated_ts`, `resolved_at`, `resolved_ts`, `duration_sec`, `latest_update_body`, `update_count`, `affected_components_json`. Constraint `UNIQUE(provider_id, external_id)` + indeks `(updated_ts DESC)`, `(provider_id, status, updated_ts DESC)`, `(started_ts DESC)`.
3. **`state_transitions`**: `id` (PK), `dedup_key` (UNIQUE), `provider_id`, `entity_type` (`provider` | `incident`), `entity_id`, `entity_name`, `from_state`, `to_state`, `severity`, `observed_at`, `observed_ts`. Indeks `(observed_ts DESC)`.
4. **`poll_runs`**: `id` (PK), `started_at`, `started_ts`, `duration_ms`, `providers_checked`, `providers_ok`, `not_modified_count`, `incidents_upserted`, `transitions_recorded`, `parse_errors`, `pruned_rows`.

**Auto-Pruning:** Setiap `PRUNE_EVERY_N_CYCLES` (default 30 siklus), engine menghapus insiden *resolved* yang lebih tua dari `RETENTION_DAYS` (default 30 hari), transisi & log poll lama, serta memangkas baris berlebih di atas batas maksimum (`MAX_INCIDENTS=5000`, `MAX_TRANSITIONS=10000`, `MAX_POLL_RUNS=2000`) sambil mempertahankan insiden aktif.

---

## 6. Model Dependency Blast-Radius & Deteksi Kaskade

- **6 Workload Archetypes** dengan bobot ketergantungan terarah terhadap 8 penyedia:
  1. `ai-agent-pipelines` (OpenAI 0.35, Anthropic 0.30, Cloudflare 0.15, GitHub 0.10, Supabase 0.10) — *AI Failover Pair*
  2. `saas-edge-web` (Cloudflare 0.35, Vercel 0.30, Supabase 0.25, DigitalOcean 0.10)
  3. `cicd-supply-chain` (GitHub 0.45, npm 0.35, Cloudflare 0.10, Vercel 0.10)
  4. `realtime-data-auth` (Supabase 0.45, Cloudflare 0.25, DigitalOcean 0.20, Vercel 0.10)
  5. `llm-support-apis` (OpenAI 0.40, Anthropic 0.35, Cloudflare 0.15, DigitalOcean 0.10) — *AI Failover Pair*
  6. `cloud-compute-mesh` (DigitalOcean 0.45, Cloudflare 0.30, GitHub 0.15, npm 0.10)
- **Failover-Aware Scoring:** Jika hanya satu penyedia AI (`openai` atau `anthropic`) yang terdegradasi sementara pasangannya operasional (`none`), skor dampak AI didiskon 35% dan AI Gateway menyarankan `FAILOVER_READY`; jika keduanya terdegradasi bersamaan, penalti penuh diterapkan dengan status `DUAL_AI_DEGRADATION`.
- **90-Minute Cascade Cluster Detector:** Sliding window mengelompokkan insiden dengan selisih waktu mulai berdekatan (`<= CASCADE_WINDOW_MIN`) yang melibatkan `>= 2` penyedia berbeda.

---

## 7. Kontrak API & CLI

### HTTP Endpoints
- `GET /` — Antarmuka dashboard web Vanilla HTML/CSS/JS.
- `GET /health` — Status DB (`WAL`, jumlah record, `last_poll`, `sse_clients`).
- `GET /api/overview` — Ringkasan lengkap: 8 provider + metrik 30 hari (MTTR median/mean), 6 skor blast-radius, saran AI Gateway, klaster kaskade aktif/historis, dan metrik global.
- `GET /api/providers` — Daftar status 8 penyedia & daftar komponen terdegradasi.
- `GET /api/incidents?provider=&status=&impact=&q=&limit=30&offset=0` — Query tervalidasi dengan paginasi.
- `GET /api/transitions?provider=&limit=30` — Timeline transisi status terbaru.
- `GET /api/blast-radius?simulate=provider:severity,...` — Evaluasi blast-radius langsung atau What-If simulasi.
- `GET /api/stream` — Server-Sent Events (`snapshot` awal, `update` per siklus ingest, heartbeat `: keep-alive` tiap 20 detik).
- `POST /api/admin/ingest` — Trigger siklus ingest manual (wajib `Authorization: Bearer <ADMIN_TOKEN>`).
- `POST /api/admin/prune` — Trigger pembersihan retensi DB manual (wajib `Authorization: Bearer <ADMIN_TOKEN>`).

### CLI (`python3 -m src.cli <command>`)
- `start` — Jalankan server HTTP/SSE dan background ingestor terjadwal.
- `once` — Jalankan 1 siklus ingest live ke SQLite, cetak ringkasan JSON, keluar `0`.
- `health` — Periksa koneksi SQLite WAL, jumlah baris, dan timestamp poll terakhir.
- `prune` — Jalankan pembersihan retensi SQLite secara manual.

---

## 8. Security & Threat Model

- **Anti-SSRF (`safe_fetch`):** Wajib `https://`, hostname wajib ada dalam `ALLOWED_HOSTS`, tanpa kredensial URL, DNS resolution via `socket.getaddrinfo` menolak seluruh IP privat/loopback/link-local/multicast/reserved (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`), redirect divalidasi ulang per hop (maks 2 hop), timeout 10s, batas body 5MB.
- **XSS & HTTP Hardening:** Semua respons memuat `Content-Security-Policy` ketat (`default-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. Frontend hanya memakai `textContent` (nol `innerHTML`).
- **Bounded Rate Limiter:** Counter per IP berbasis `OrderedDict` dengan kapasitas maks 10.000 IP dan pembersihan entri kedaluwarsa otomatis; respons `429` menyertakan header `Retry-After`.
- **Fail-Closed Admin Auth:** Jika `ADMIN_TOKEN` kosong, endpoint admin mengembalikan `503`. Token dibandingkan memakai `hmac.compare_digest` (constant-time).
- **Resource Safety:** `MAX_SSE_CLIENTS=100` (mengembalikan `503` saat penuh) dengan pembersihan antrean di `try/finally`, plus limit `systemd` `MemoryMax=256M`.
