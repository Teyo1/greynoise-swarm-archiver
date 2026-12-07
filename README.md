# GreyNoise Swarm Archive & Daily Threat Digest

Serverless, near-zero-cost CTI telemetry pipeline that archives **100% of GreyNoise Swarm sensor sessions** into hourly UTC JSONL files on Google Drive and delivers a daily, noise-filtered threat intelligence digest and Google Sheets tracker using **Google Apps Script**.

> **Economics & Scale:** ~€1 sensor activation (e.g., low-cost cloud VM) + **€0/month** serverless compute and storage via Google Apps Script and Google Drive, engineered to sustain **~30,000+ sessions/day** without dropping truncated API windows.

---

## Motivation

Deploying an internet-facing honeypot/sensor is only half the problem — retaining **lossless, queryable telemetry** without maintaining databases, ELK clusters, or paid SIEM ingestion is where most independent CTI setups break down.

This project participates in internet-wide malicious traffic observation while archiving complete session telemetry (network flows, TCP/TLS/SSH/HTTP fingerprints, source ASN/geo intelligence, and GreyNoise enrichment) in an open, tool-agnostic **hourly JSONL** format ready for downstream analysis in **DuckDB**, **Python**, or **MISP**.

---

## Architecture

The pipeline is split into **two independent standalone Google Apps Script projects** decoupled through structured Google Drive folders:

```mermaid
flowchart LR
    Sensor["GreyNoise Swarm Sensor (~30,000+ sessions/day)"] -->|"v3 Sessions API"| Collect["collector/Code.gs: collectRawSessions (every 10 min)"]
    Collect -->|"Auto time-window splitting + dedup"| Raw[("Google Drive: 01_Raw/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl")]
    Raw -->|"Read last 6 UTC hours"| Enrich["collector/Code.gs: enrichSessions (every 15 min)"]
    GNComm["GreyNoise Community API + /v3/sessions/{id}"] -->|"6h cache + payload details"| Enrich
    Enrich -->|"Write v3.0 unified JSONL"| Enriched[("Google Drive: 02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl")]

    Enriched -->|"Read-only scan (~09:30 daily)"| Digest["daily-digest/Code.gs: sendYesterdayDigest"]
    Digest -->|"Filter benign scanners (Cortex Xpanse, Modat, Censys, Infrawatch, ONYPHE, Nokia Deepfield)"| Triage{"Signal Triage & Priority Scoring"}
    Triage -->|"Append deduplicated rows"| Sheet[("Google Sheets: 03_Reports/GreyNoise_Interesting_Hits")]
    Triage -->|"KPIs, Top-N & notable groups"| Email["HTML + Plain-Text Daily Digest (MailApp)"]
```

### Why Two Independent Projects?

1. **`collector/Code.gs`** manages GreyNoise API credentials, recursive pagination/splitting, raw archival, and v3.0 enrichment on 10-minute and 15-minute triggers.
2. **`daily-digest/Code.gs`** holds **no API keys** and accesses `02_Enriched/` **read-only**. You can adjust alert thresholds, HTTP exploitation keywords, or email formatting anytime without touching or risking the production collector.

---

## Key Features

- **100% Lossless Collection (`collector/Code.gs`)**
  - **Automatic Time-Window Splitting:** GreyNoise API queries may return fewer results than `total`. Whenever `reportedTotal > gotCount`, `fetchAllSessionsInWindow_()` recursively splits the window down to `MIN_SPLIT_WINDOW_MS` (`100` ms, `MAX_SPLIT_FANOUT: 12`, `MAX_SPLIT_DEPTH: 10`) until 100% of sessions are captured.
  - **Delayed PCAP Resilience & Watermarking:** Re-polls with a backward overlap (`OVERLAP_MINUTES: 10`), checkpoints progress in `PropertiesService` (`GN_SWARM_RAW_WATERMARK_MS_V3`), deduplicates by `event_id`, and exits gracefully before Google Apps Script's 6-minute execution limit (`MAX_RUNTIME_MS: 240000`).
  - **Concurrency Protection:** Uses `LockService.getScriptLock()` so overlapping triggers never corrupt hourly files.
- **Hourly UTC JSONL Archive Ready for DuckDB / Python / MISP**
  - Symmetrical UTC hierarchy under `GreyNoise Swarm Archive/`:
    - `01_Raw/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl` (lossless raw merged sessions)
    - `02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl` (standardized `schema_version: "3.0"` records)
  - Single-line NDJSON (`application/x-ndjson`), ready to query directly with DuckDB (`read_json_auto('**/*.jsonl')`), pandas/polars, or `jq`.
  - Includes `enrichFullArchive()` for full historical backfills and 6-hour `CacheService` caching for GreyNoise Community IP lookups.
- **Pyramid of Pain Fingerprints**
  - Extracts multi-layer indicators: **JA4T**, **JA3 / JA3S / JA4**, **HASSH / HASSH Server**, **HTTP method / URI / path / headers / body SHA-256**, **TLS SNI / cipher / version**, **TCP flags / SYN-ACK validation / TTL / ISN**, **ASN / route / datacenter / rDNS**, **Bot / VPN / Tor / Bogon** flags, and **GreyNoise actors, tags & CVEs**.
- **Signal Over Noise (`daily-digest/Code.gs`)**
  - Reads `02_Enriched/` read-only for the previous full calendar day (`00:00–23:59` in `CONFIG.TIMEZONE`) and sends an HTML + plain-text report at ~`09:30`.
  - Automatically drops `classification === 'benign'` commercial scanners (such as Cortex Xpanse, Modat, Censys, Infrawatch, ONYPHE, and Nokia Deepfield) from actionable alerts while keeping full 24-hour volume statistics intact.
  - Scores and prioritizes notable hits (`CVE` = 100, `FUXA/POST-HTTP` = 90, `MALICIOUS-HTTP` = 80, `HTTP` = 70, `MALICIOUS-PAYLOAD` = 60, `MALICIOUS` = 50, `SUSPICIOUS-PAYLOAD` = 40) and appends unique hits to `03_Reports/GreyNoise_Interesting_Hits` (tab `Interesting`, capped safely at `100,000` rows).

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

## Enriched JSONL Schema (`v3.0`)

Each line in `02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl` follows the unified `3.0` schema built by `buildUnifiedRecord_()`. View the full anonymized RFC 5737 sample event in [`examples/enriched_sample.json`](examples/enriched_sample.json).

```json
{
  "event_meta": {
    "event_id": "gn-sess-example-00000000-0000-4000-8000-000000000001",
    "timestamp_utc": "2026-12-07T08:14:22.415Z",
    "schema_version": "3.0"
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
    "ja4t": ["64240_2-4-8-1-3_1460_7"]
  },
  "application_payload": {
    "http": {
      "method": "POST",
      "uri": "/api/runscript",
      "host": "203.0.113.42:1881"
    }
  },
  "greynoise_enrichment": {
    "classification": "malicious",
    "noise": true,
    "riot": false,
    "link": "https://viz.greynoise.io/ip/198.51.100.24"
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
├── .gitignore
├── LICENSE
├── README.md
├── collector/
│   └── Code.gs                  # Raw session collector (10m) & v3.0 enricher (15m)
├── daily-digest/
│   └── Code.gs                  # Read-only triage, Google Sheets sync & daily HTML digest (~09:30)
├── docs/
│   └── images/
│       ├── daily-digest.png
│       ├── interesting-hits-sheet.png
│       └── sensor-overview.png
└── examples/
    └── enriched_sample.json     # Anonymized v3.0 record using RFC 5737 documentation IPs
```

---

## Deployment Guide

### Prerequisites
- A GreyNoise account with an active Swarm sensor and API key.
- A Google account with Google Drive, Google Sheets, and Google Apps Script access.

### Project 1: Collector & Enricher (`collector/Code.gs`)

1. Open [script.google.com](https://script.google.com) and create a **New project** (e.g., `GreyNoise Swarm Collector`).
2. Replace `Code.gs` with [`collector/Code.gs`](collector/Code.gs).
3. Update `CONFIG` at the top of the file:
   - **`API_KEY`**: Replace `'YOUR_GREYNOISE_API_KEY_HERE'` with your GreyNoise API key.
   - **`ONLY_AFTER_UTC`**: Set your collection start timestamp in UTC ISO format (e.g., `'2026-12-01T00:00:00Z'`).
   - **`EXCLUDE_PROFILES` / `INCLUDE_ONLY_PROFILES`**: Optional persona filters (default excludes `'Google Web Server'`).
4. Save the project, select **`testApiKey`** from the toolbar dropdown, and click **Run** to authorize Google Drive and `UrlFetchApp` scopes and confirm API connectivity.
5. Run **`runFullPipeline`** once to verify end-to-end collection into `GreyNoise Swarm Archive/01_Raw/` and enrichment into `02_Enriched/`.
6. Run **`installTriggers`** to schedule automated background execution:
   - `collectRawSessions` every `10` minutes (`RAW_POLL_MINUTES`)
   - `enrichSessions` every `15` minutes (`ENRICH_POLL_MINUTES`)

> **Maintenance Helpers:** Run `enrichFullArchive()` manually to backfill enrichment across all historical raw files, `resetWatermark()` to reset the raw collection watermark to `ONLY_AFTER_UTC`, or `removeTriggers()` to clear all triggers.

### Project 2: Daily Digest & Sheets Tracker (`daily-digest/Code.gs`)

1. Open [script.google.com](https://script.google.com) and create a **second, separate standalone project** (e.g., `GreyNoise Daily Digest`).
2. Replace `Code.gs` with [`daily-digest/Code.gs`](daily-digest/Code.gs).
3. Update `CONFIG` at the top of the file:
   - **`RECIPIENT_EMAIL`**: Replace `'your.email@example.com'` with your destination email address, or set to `''` to automatically use your active Google account email.
   - **`PLUS_ALIAS_TAG`**: Optional Gmail `+tag` (e.g., `'greynoise'`) for inbox filtering.
   - **`TIMEZONE` / `SEND_HOUR` / `SEND_MINUTE`**: Configure your local IANA timezone (e.g., `'UTC'`, `'America/New_York'`, `'Europe/Helsinki'`) and send time (defaults to ~`09:30`).
   - **`FUXA_KEYWORDS`**: Customize high-priority HTTP keywords matching your sensor personas.
4. Save the project, select **`testDailyDigestLast24h`**, and click **Run** to authorize Google Drive, Google Sheets, and `MailApp` permissions. This initializes `03_Reports/GreyNoise_Interesting_Hits` (tab `Interesting`) and sends a test digest covering the last 24 hours.
5. Run **`installDigestTrigger`** to schedule `sendYesterdayDigest` daily at ~`09:30` (`removeDigestTrigger` clears triggers).

---

## OPSEC & Responsible Use

- **Secrets & PII Hygiene:** Never commit live `API_KEY` values, personal email addresses, live sensor public IPs, `*.bc.googleusercontent.com` hostnames, or `workspace_id` / `sensor_id` identifiers to version control.
- **Private Archive Storage:** Keep your `GreyNoise Swarm Archive` Google Drive folder and `GreyNoise_Interesting_Hits` spreadsheet private. Anonymize sensor IPs and internal metadata before sharing exported JSONL datasets publicly.
- **Responsible Telemetry Use:** This project is intended strictly for defensive security research, threat intelligence archival, and educational purposes in accordance with GreyNoise terms of service and applicable laws.

---

## Roadmap

- [ ] **JA4T + HTTP URI Campaign Clustering:** Group coordinated scanning and exploitation waves across source ASNs and rotating IPs.
- [ ] **Filtered MISP Export:** Automated export of high-confidence non-benign hits (`CVE`, `FUXA/POST-HTTP`, `MALICIOUS-HTTP`) as MISP events/attributes.
- [ ] **DuckDB & Python Analytical Notebooks:** Pre-built SQL queries and Jupyter notebooks for trend analysis over synced hourly `.jsonl` files.

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
