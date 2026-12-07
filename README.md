# GreyNoise Swarm Archive & Daily Threat Digest

![CI](https://github.com/teyo1/greynoise-swarm-archiver/actions/workflows/ci.yml/badge.svg)

Serverless, near-zero-cost CTI telemetry pipeline that archives GreyNoise Swarm sensor sessions into hourly UTC JSONL files on Google Drive (**lossless by design, with automated gap detection**) and delivers a daily, noise-filtered threat intelligence digest and hardened Google Sheets tracker using **Google Apps Script**.

> **Economics & Scale:** ~€1 sensor activation (e.g., low-cost cloud VM) + **€0/month** serverless compute and storage via Google Apps Script and Google Drive, engineered to sustain **~30,000+ sessions/day** without dropping truncated API windows.

---

## Motivation

Deploying an internet-facing honeypot/sensor is only half the problem — retaining **high-integrity, queryable telemetry** (**lossless by design, with automated gap detection**) without maintaining databases, ELK clusters, or paid SIEM ingestion is where most independent CTI setups break down.

This project participates in internet-wide malicious traffic observation while archiving complete session telemetry (network flows, TCP/TLS/SSH/HTTP fingerprints, source ASN/geo intelligence, and GreyNoise enrichment) in an open, tool-agnostic **hourly JSONL** format (`schema_version: "3.1"`) ready for downstream analysis in **DuckDB**, **Python**, or **MISP**.

---

## Architecture

The pipeline is split into **two independent standalone Google Apps Script projects** decoupled through structured Google Drive folders:

```mermaid
flowchart LR
    Sensor["GreyNoise Swarm Sensor (~30,000+ sessions/day)"] -->|"v3 Sessions API"| Pipeline["collector/Code.gs: collectAndEnrich (every 10 min, single lock)"]
    Pipeline -->|"Auto time-window splitting + dedup"| Raw[("Google Drive: 01_Raw/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl")]
    Pipeline -->|"Unresolvable burst gaps"| Gaps[("Google Drive: 03_Reports/collection_gaps.jsonl")]
    Raw -->|"Read last 6 UTC hours"| Pipeline
    GNComm["GreyNoise Community API + /v3/sessions/{id}"] -->|"6h cache + payload details"| Pipeline
    Pipeline -->|"Write v3.1 unified JSONL"| Enriched[("Google Drive: 02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl")]

    Enriched -->|"Read-only scan (~09:30 daily)"| Digest["daily-digest/Code.gs: sendYesterdayDigest"]
    Raw -->|"Coverage baseline check"| Digest
    Gaps -->|"Gap alert check"| Digest
    Digest -->|"Filter benign scanners (Cortex Xpanse, Modat, Censys, Infrawatch, ONYPHE, Nokia Deepfield)"| Triage{"Signal Triage & Priority Scoring"}
    Triage -->|"Formula-safe sanitized rows"| Sheet[("Google Sheets: 03_Reports/GreyNoise_Interesting_Hits")]
    Triage -->|"Coverage banner, KPIs & notable groups"| Email["HTML + Plain-Text Daily Digest (MailApp)"]
```

### Why Two Independent Projects?

1. **`collector/Code.gs`** loads your GreyNoise API key from **Script Properties** (`GREYNOISE_API_KEY`), performs recursive pagination/splitting, tracks collection gaps, and runs raw archival + v3.1 enrichment under a single lock (`collectAndEnrich`).
2. **`daily-digest/Code.gs`** holds **no API keys** and accesses `01_Raw/`, `02_Enriched/`, and `03_Reports/collection_gaps.jsonl` **read-only**. You can adjust triage thresholds, HTTP exploitation keywords, or email formatting anytime without risking the production collector.

---

## Key Features (v1.1.1)

- **Lossless by Design, with Automated Gap Detection (`collector/Code.gs`)**
  - **Automatic Time-Window Splitting:** GreyNoise API queries may return fewer results than `total`. Whenever `reportedTotal > gotCount`, `fetchAllSessionsInWindow_()` recursively splits the window down to `MIN_SPLIT_WINDOW_MS` (`100` ms, `MAX_SPLIT_FANOUT: 12`, `MAX_SPLIT_DEPTH: 10`), targeting full session capture.
  - **Explicit Gap Recording:** If an extreme burst still exceeds capacity at `MIN_SPLIT_WINDOW_MS` or `MAX_SPLIT_DEPTH`, the watermark keeps advancing (never deadlocking the pipeline) while recording structured gap entries in `03_Reports/collection_gaps.jsonl` and surfacing them in the daily digest.
  - **Single-Lock Unified Scheduling:** `collectAndEnrich()` runs raw collection (`MAX_COLLECT_RUNTIME_MS: 180000`) followed by enrichment (`MAX_RUNTIME_MS: 270000`) under a single `LockService.getScriptLock()`, eliminating lock starvation between overlapping triggers.
  - **Calibrated Overlap & Watermarking:** Uses `OVERLAP_MINUTES: 20` (operators should calibrate this from the P99.9 of `event_meta.ingest_delay_ms` observed in their own archive) and `PropertiesService` watermark (`GN_SWARM_RAW_WATERMARK_MS_V3`).
  - **Drive I/O Optimization:** Per-run `folderCache` eliminates repeated `YYYY/MM/DD` Drive folder lookups, and `mergeAndWriteHourlyJsonl_()` merges into `cachedIndex` in memory without re-reading the same hourly file.
- **Strict `null` vs `false` Schema (`v3.1`)**
  - Uses `toNullableBoolean_()` so missing, skipped, or rate-limited attributes (`riot`, `noise`, `spoofable`, `tcp_syn_validated`, `tcp_syn_ack_validated`, `swapped`, `is_bot`, `is_vpn`, `is_tor`, `is_mobile`, `is_bogon`, `rdns_validated`, and `last_seen`) stay `null` instead of falsely coercing to `false` or synthetic timestamps.
- **Google Sheets Formula Injection Defense (`daily-digest/Code.gs`)**
  - Every untrusted cell passes through `sanitizeSheetCell_()` (neutralizing leading whitespace/control characters followed by `=`, `+`, `-`, `@`, `\t`, or `\r` with a leading `'`) and receives `.setNumberFormat('@')` dynamically across all non-numeric headers derived from `INTERESTING_HEADERS` (`getTextColumnRuns_()`), while preserving numeric `Priority` and `Data Bytes` columns (`NUMERIC_INTERESTING_HEADERS`).
- **Raw vs. Enriched Coverage & Gap Alerts**
  - Compares unique sessions in `01_Raw` vs. `02_Enriched` across the digest period and checks `03_Reports/collection_gaps.jsonl` for overlapping bursts, rendering a color-coded status banner in both HTML and plain-text emails.
- **Signal Over Noise & Normalized Grouping**
  - Suppresses `classification === 'benign'` commercial scanners (Cortex Xpanse, Modat, Censys, Infrawatch, ONYPHE, Nokia Deepfield) while keeping full 24h metrics.
  - Separates `FUXA-HTTP` (priority 95, tightened `FUXA_KEYWORDS`) from generic `HTTP-WRITE` (`POST`/`PUT`/`DELETE`/`PATCH`, priority 85), `MALICIOUS-HTTP` (80), and `HTTP` (70).
  - Sorts `tags`, `cves`, and `actors` alphabetically before grouping so equivalent tag sets never split into duplicate digest rows.

---

## Screenshots

### Sensor Overview (GreyNoise Swarm UI)
![GreyNoise Swarm Sensor Overview](docs/images/sensor-overview.png)

### Daily Threat Digest Email
![HTML Daily Digest Header and KPI Cards](docs/images/daily-digest.png)
*Caption: Captured from an earlier personal Finnish instance (redacted); the scripts in this repository output 100% English templates and labels.*

### Actionable Hits Tracker (`GreyNoise_Interesting_Hits`)
![Google Sheets Actionable Hits Tracker](docs/images/interesting-hits-sheet.png)
*Caption: Captured from an earlier personal Finnish instance with sensor/source IPs redacted; the scripts in this repository use English column headers (`Interesting` tab).*

<!-- To add more screenshots, place PNG/JPG files in docs/images/ and embed them above. -->

---

## Enriched JSONL Schema (`v3.1`)

Each line in `02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl` follows the unified `3.1` schema built by `buildUnifiedRecord_()`. View the full anonymized RFC 5737 sample event in [`examples/enriched_sample.json`](examples/enriched_sample.json).

```json
{
  "event_meta": {
    "event_id": "gn-sess-example-00000000-0000-4000-8000-000000000001",
    "timestamp_utc": "2026-12-07T08:14:22.415Z",
    "schema_version": "3.1"
  },
  "network_flow": {
    "src_ip": "198.51.100.24",
    "src_port": 54321,
    "dst_ip": "203.0.113.42",
    "dst_port": 1881,
    "protocols": ["http", "tcp"],
    "has_payload": true
  },
  "tcp_fingerprint": {
    "ja4t": ["64240_2-4-8-1-3_1460_7"],
    "tcp_syn_validated": true,
    "tcp_syn_ack_validated": null
  },
  "application_payload": {
    "http": {
      "method": "POST",
      "uri": "/api/runscript",
      "host": "203.0.113.42:1881"
    }
  },
  "greynoise_enrichment": {
    "session_classification": "malicious",
    "classification": "malicious",
    "spoofable": null,
    "community_lookup_status": "skipped",
    "noise": null,
    "riot": null,
    "last_seen": null
  },
  "tags_classification": {
    "tags": ["FUXA RCE Attempt", "HTTP POST Scanner"],
    "cves": ["CVE-2026-00001"]
  }
}
```

---

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── ci.yml                   # Node.js unit tests, static checks & Gitleaks scan
├── .gitleaks.toml                   # Gitleaks allowlist for documentation placeholders/mocks
├── .gitignore
├── LICENSE
├── README.md
├── package.json
├── collector/
│   └── Code.gs                      # Unified collector & v3.1 enricher (single lock)
├── daily-digest/
│   └── Code.gs                      # Read-only coverage/gap checks, sanitized Sheets sync & digest
├── docs/
│   └── images/
│       ├── daily-digest.png
│       ├── interesting-hits-sheet.png
│       └── sensor-overview.png
├── examples/
│   └── enriched_sample.json         # Anonymized v3.1 record using RFC 5737 documentation IPs
└── tests/
    ├── collector.test.js            # Collector, gap tracking, schema v3.1 & cache tests
    ├── daily-digest.test.js         # Formula injection, coverage, classification & cache tests
    └── helpers/
        └── gas-mocks.js             # In-memory Google Apps Script mock environment
```

---

## Deployment Guide

### Prerequisites
- A GreyNoise account with an active Swarm sensor and API key.
- A Google account with Google Drive, Google Sheets, and Google Apps Script access.

### Project 1: Collector & Enricher (`collector/Code.gs`)

1. Open [script.google.com](https://script.google.com) and create a **New project** (e.g., `GreyNoise Swarm Collector`).
2. Replace `Code.gs` with [`collector/Code.gs`](collector/Code.gs).
3. Configure your GreyNoise API key securely in **Script Properties** (the only recommended method; never store keys in `Code.gs` or invoke parameterized helpers in the editor):
   - Open **Project Settings -> Script Properties -> Add script property**.
   - Set **Property** = `GREYNOISE_API_KEY` and **Value** = `<your GreyNoise API key>`.
4. Update non-secret settings in `CONFIG` at the top of `collector/Code.gs`:
   - **`ONLY_AFTER_UTC`**: Set your collection start timestamp in UTC ISO format (e.g., `'2026-12-01T00:00:00Z'`).
   - **`EXCLUDE_PROFILES` / `INCLUDE_ONLY_PROFILES`**: Optional persona filters (default excludes `'Google Web Server'`).
   - **`OVERLAP_MINUTES`**: Defaults to `20`; adjust after inspecting P99.9 `event_meta.ingest_delay_ms` in your archive.
5. Save the project, select **`testApiKey`** from the toolbar dropdown, and click **Run** to authorize Google Drive and `UrlFetchApp` scopes and confirm API connectivity.
6. Run **`runFullPipeline`** once to verify end-to-end collection into `GreyNoise Swarm Archive/01_Raw/` and enrichment into `02_Enriched/`.
7. Run **`installTriggers`** to schedule the unified single-lock trigger:
   - `collectAndEnrich` every `10` minutes (`PIPELINE_POLL_MINUTES`).

> **Maintenance Helpers:** Run `collectRawSessions()` or `enrichSessions()` standalone when needed, `enrichFullArchive()` to backfill enrichment across all historical raw files, `resetWatermark()` to reset the raw watermark to `ONLY_AFTER_UTC`, or `removeTriggers()` to clear triggers.

### Project 2: Daily Digest & Sheets Tracker (`daily-digest/Code.gs`)

1. Open [script.google.com](https://script.google.com) and create a **second, separate standalone project** (e.g., `GreyNoise Daily Digest`).
2. Replace `Code.gs` with [`daily-digest/Code.gs`](daily-digest/Code.gs).
3. Update `CONFIG` at the top of the file:
   - **`RECIPIENT_EMAIL`**: Replace `'your.email@example.com'` with your destination email address, or set to `''` to automatically use your active Google account email.
   - **`PLUS_ALIAS_TAG`**: Optional Gmail `+tag` (e.g., `'greynoise'`) for inbox filtering.
   - **`TIMEZONE` / `SEND_HOUR` / `SEND_MINUTE`**: Configure your local IANA timezone (e.g., `'UTC'`, `'America/New_York'`, `'Europe/Helsinki'`) and send time (defaults to ~`09:30`).
   - **`FUXA_KEYWORDS`**: Customize persona-specific HTTP keywords matching your deployed sensors.
4. Save the project, select **`testDailyDigestLast24h`**, and click **Run** to authorize Google Drive, Google Sheets, and `MailApp` permissions. This initializes `03_Reports/GreyNoise_Interesting_Hits` (tab `Interesting`) and sends a test digest covering the last 24 hours.
5. Run **`installDigestTrigger`** to schedule `sendYesterdayDigest` daily at ~`09:30` (`removeDigestTrigger` removes triggers).

### Optional: Deploying with `clasp`

If you prefer CLI-based deployment instead of pasting scripts into the Apps Script web editor, you can deploy each standalone project using Google's [`@google/clasp`](https://github.com/google/clasp):

```bash
npm install -g @google/clasp
clasp login

# Deploy Project 1 (collector)
cd collector
clasp create --type standalone --title "GreyNoise Swarm Collector"
clasp push

# Deploy Project 2 (daily-digest)
cd ../daily-digest
clasp create --type standalone --title "GreyNoise Daily Digest"
clasp push
```

> **Note:** Keep generated `.clasp.json` files (which contain your personal Apps Script `scriptId`) and `~/.clasprc.json` credentials out of version control. Configure `GREYNOISE_API_KEY` in **Project Settings -> Script Properties** after pushing.

---

## Testing & CI

This repository includes zero-dependency unit tests built on Node.js's native `node:test` runner (`Node.js >= 20`) and a GitHub Actions workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) running syntax checks, unit tests, and Gitleaks secret scanning on every push and pull request.

Run syntax checks and unit tests locally:

```bash
npm run lint:syntax
npm test
```

---

## OPSEC & Responsible Use

- **Secrets & PII Hygiene:** Store API keys exclusively in Apps Script **Script Properties** (`GREYNOISE_API_KEY`). Never commit live `API_KEY` values, personal email addresses, live sensor public IPs, `*.bc.googleusercontent.com` hostnames, or `workspace_id` / `sensor_id` identifiers to version control.
- **Private Archive Storage:** Keep your `GreyNoise Swarm Archive` Google Drive folder and `GreyNoise_Interesting_Hits` spreadsheet private. Anonymize sensor IPs and internal metadata before sharing exported JSONL datasets publicly.
- **Responsible Telemetry Use:** This project is intended strictly for defensive security research, threat intelligence archival, and educational purposes in accordance with GreyNoise terms of service and applicable laws.

---

## Roadmap

- [ ] **JA4T + HTTP URI Campaign Clustering:** Group coordinated scanning and exploitation waves across source ASNs and rotating IPs.
- [ ] **Filtered MISP Export:** Automated export of high-confidence non-benign hits (`CVE`, `FUXA-HTTP`, `HTTP-WRITE`, `MALICIOUS-HTTP`) as MISP events/attributes.
- [ ] **DuckDB & Python Analytical Notebooks:** Pre-built SQL queries and Jupyter notebooks for trend analysis over synced hourly `.jsonl` files.

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
