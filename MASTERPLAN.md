# MASTERPLAN — CascadeWatch: Ritual Harian 30 Menit & Playbook 90 Hari Big Tech

> **Prinsip Inti:** Pemilik visi bertindak sebagai *Principal Strategist & Decision Maker* (otak); AI + **CascadeWatch** di VPS bertindak sebagai *24/7 Telemetry Analyst & Executor*.

---

## Bagian 1 — Ritual Produktivitas Harian 30 Menit (Berbasis Data Live VPS)

Jalankan ritual ini setiap pagi (08:30–09:00) menggunakan telemetry SQLite WAL yang dikumpulkan VPS CascadeWatch secara otomatis setiap 120 detik.

### Menit 0–5: Triage Postur Global & Sinyal AI Gateway
1. Buka dashboard live (`https://radar.<domain-anda>`) atau tarik snapshot terminal:
   ```bash
   curl -sS https://radar.<domain-anda>/api/overview | jq '{posture: .global_posture, risk: .global_risk_score, ai: .ai_gateway_advice, active_cascades: .active_cascade_count}'
   ```
2. **Keputusan Cepat:**
   - Jika `ai_gateway_advice.status == "FAILOVER_ACTIVE"`, verifikasi apakah workflow agent/API harian Anda sudah diarahkan ke provider cadangan (`primary` yang direkomendasikan) sebelum memulai sesi kerja berat.
   - Jika `global_risk_score >= 30`, cek workload mana yang berada di zona `elevated` atau `critical`.

### Menit 5–15: AI-Assisted Anomaly & Postmortem Synthesis
1. Ekspor transisi dan insiden 24 jam terakhir dari endpoint resmi:
   ```bash
   curl -sS "https://radar.<domain-anda>/api/incidents?status=all&limit=20"
   curl -sS "https://radar.<domain-anda>/api/transitions?limit=20"
   ```
2. Berikan ringkasan JSON tersebut ke asisten AI dengan prompt tajam:
   - *"Identifikasi pola korelasi antar-provider (mis. Cloudflare -> Vercel/Supabase atau OpenAI -> GitHub), hitung komponen mana yang paling sering berulang minggu ini, dan rangkum akar masalah dalam 5 poin teknis."*
3. Jika muncul klaster kaskade 90 menit (`cascade_cluster_count` bertambah), catat pasangan provider yang gagal bersamaan untuk audit arsitektur.

### Menit 15–25: Eksekusi Aksi Rekayasa & Micro-Insight Publik
Pilih **1 aksi bernilai tinggi** hari ini:
- **Opsi A (Engineering Hardening):** Jika satu workload terus berada di skor tinggi, sesuaikan bobot ketergantungan di `src/analytics.py` agar mencerminkan arsitektur proyek Anda yang terbaru, atau tambahkan aturan circuit-breaker di aplikasi produksi Anda.
- **Opsi B (What-If Tabletop Drill):** Jalankan simulasi What-If via `/api/blast-radius?simulate=<provider>:critical` untuk menguji skenario kegagalan penyedia utama sebelum terjadi sungguhan.
- **Opsi C (Thought Leadership):** Terbitkan 1 utas teknis singkat berbasis angka empiris dari CascadeWatch (mis. *"Data live 7 hari terakhir: MTTR median OpenAI vs Anthropic dan mengapa retry storm memperpanjang degradasi"*).

### Menit 25–30: Log Keputusan & Compounding Knowledge
1. Catat 3 baris di log pribadi: *(1) Insiden/klaster utama hari ini, (2) Keputusan mitigasi/failover yang diambil, (3) Satu ide perbaikan otomatisasi untuk besok.*
2. Pastikan service VPS tetap sehat dengan `curl -sS https://radar.<domain-anda>/health` (`journal_mode == "wal"`, `parse_errors == 0`).

---

## Bagian 2 — Playbook 90 Hari: Membangun Sinyal Teknis Kuat untuk Rekruter Big Tech

Target perusahaan: **Google (SRE / Cloud), Meta (Production Engineering), Cloudflare, Stripe, Datadog, Anthropic/OpenAI Infrastructure**.

### Bulan 1 (Hari 1–30): Production Soak, Observability Empiris, & Memory Proof
1. **Deploy Permanen di VPS:** Jalankan `sudo DOMAIN=radar.<domain> APP_PORT=8090 bash deploy/install-vps.sh` + `certbot --nginx` sehingga URL live dapat diakses rekruter 24/7.
2. **Kumpulkan Dataset Empiris 30 Hari:** Biarkan CascadeWatch merekam transisi dan MTTR nyata selama 30 hari penuh tanpa downtime.
3. **Dokumentasikan Bukti Efisiensi Resource (< 256MB RAM):**
   - Ambil output `systemctl status cascadewatch`, `ps -o pid,rss,vsz,comm -p $(pgrep -f src.cli)`, serta ukuran file SQLite WAL setelah auto-pruning berjalan.
   - Tambahkan tabel *Measured Production Footprint* ke `README.md` (mis. RSS aktual ~25–45MB pada 8 feed + 100 koneksi SSE).

### Bulan 2 (Hari 31–60): Deep Technical Writing & Architecture Artifacts
1. **Publikasikan Artikel Deep-Dive #1 (Engineering Systems):**
   - Judul: *"Building a Zero-Dependency Cloud & AI Outage Radar Under 50MB RAM Using Python Stdlib, SQLite WAL, and SSE"*.
   - Soroti trade-off rekayasa nyata: serial writer vs thread-pool fetcher pada SQLite WAL, `OrderedDict` bounded rate limiter tanpa memory leak, redirect-safe DNS anti-SSRF guard, dan `hmac.compare_digest` fail-closed auth.
2. **Publikasikan Laporan Data Empiris #2 (Reliability Insights):**
   - Judul: *"30 Days of Live Cloud & AI Telemetry: Empirical MTTR & Cross-Provider Cascade Correlation"*.
   - Gunakan query SQL langsung terhadap `cascadewatch.db` untuk menampilkan median MTTR per vendor, frekuensi insiden per lapisan (*AI Inference* vs *Edge* vs *CI/CD*), dan studi kasus klaster 90 menit.

### Bulan 3 (Hari 61–90): Benchmarking, Open-Source Polish, & Interview Readiness
1. **Jalankan Benchmark Reproducible:**
   - Uji beban `/api/overview` dan `/api/stream` (mis. 100 klien SSE paralel + burst rate limit) dan simpan laporan metrik latensi p50/p95/p99 serta konsumsi RAM puncak di `docs/BENCHMARKS.md` atau `README.md`.
2. **Perkuat Sinyal Portofolio GitHub:**
   - Pastikan badge GitHub Actions CI hijau (`python3 -m unittest discover -s tests -v`), tambahkan screenshot dashboard live di `README.md`, dan pin repositori `cascadewatch` di profil GitHub (`kijultzy`).
3. **Konversi ke Narasi STAR untuk Interview Big Tech:**
   - **Reliability / Blast-Radius:** Bagaimana model DAG berbobot + failover pair mengurangi false alarm saat 1 provider LLM terdegradasi.
   - **Security by Design:** Bagaimana `_SafeRedirectHandler` + `validate_url_and_resolve` mencegah DNS-rebinding/redirect SSRF ke metadata cloud (`169.254.169.254`).
   - **Operational Discipline:** Bagaimana auto-pruning retensi SQLite + `MemoryMax=256M` menjaga VPS berjalan berbulan-bulan tanpa disk/RAM exhaustion.
4. **Outreach Terarah:** Kirim tautan repo + URL dashboard live + ringkasan 3 kalimat metrik produksi ke *Engineering Manager* / *Technical Recruiter* di tim SRE, Core Infrastructure, atau AI Platform.
