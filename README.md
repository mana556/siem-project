# SIEM Project

## Architecture & Component Pipeline

```mermaid
flowchart LR
    Agent["Agents\nCollectors + SQLite spool"] -->|"Bearer-auth HTTP/HTTPS"| Ingest["FastAPI /ingest\nvalidate + enrich"]
    Ingest --> Queue["Per-worker async queue"]
    Queue --> Writer["Batch SQLite writer"]
    Rules["YAML detection rules"] --> Evaluate["Live rule evaluation"]
    Writer --> SQLite["SQLite\nevents + alerts + dedup + webhook outbox"]
    Evaluate --> SQLite
    SQLite --> Dashboard["Dashboard / SSE"]
    SQLite --> API["Health + alerts API"]
    SQLite --> Webhook["Optional alert webhook"]
```

## Dashboard & Alert Screenshots

The replay capture shows the live dashboard with event summary cards, a rule alert table,
hourly activity chart, source breakdown, and the alert-origin GeoIP map.

![Rule replay dashboard](screenshots/01-rule-replay.png)

The GeoIP capture shows a tested alert source mapped to its approximate location.

![Alert source GeoIP map](screenshots/02-requested-ip-location.png)

## User stories and implementation status

### US1 - Tailscale LAN + shared JSON schema

**Status: Implemented for the prototype**

- Done:
  - Shared event contract and validation rules exist in [shared/schema.py](shared/schema.py).
  - Agent events include `agent_id`, `seq`, `ts_utc`, `source`, and `raw_msg`.
  - Remote agent ingestion uses a shared Bearer token and certificate-verified HTTPS; plain HTTP is restricted to loopback.
  - Tailscale Serve can expose a loopback-bound receiver over HTTPS.
  - Optional `src_ip`, `geo_country`, `geo_city`, `geo_lat`, and `geo_lon` fields cover receiver enrichment.
- Missing / next:
  - Consider schema versioning and documenting receiver-added fields if downstream consumers need a stable enriched-event contract.

### US2 - Async queue receiver + real-time DB

**Status: Implemented for same-host multi-worker deployment**

- Done:
  - FastAPI asynchronous `/ingest` endpoint in [receiver/app.py](receiver/app.py).
  - Each worker has a bounded 10,000-event in-memory queue and batch writer.
  - Background writer with 100-event batches and a 50 ms flush interval.
  - Multiple workers can write to the same local SQLite WAL database; SQLite serializes commits across connections.
  - `/ingest` acknowledges only after commit; SQLite uses `synchronous=FULL`.
  - Burst test delivers 300 events using `SIEM_INGEST_TOKEN`; remote test URLs must use HTTPS.
  - Validated agent events use a unique `agent_id + seq` SQLite key, so an at-least-once retry is stored once. Existing duplicate live/archive rows are removed during database initialization.
  - Expired live events are archived daily after 90 days to `receiver/archive/events_archive.db`, then removed from the live `events` table.
  - Live health check on 2026-12-24 returned `status=ok` with `queue_depth=0`.
- Missing / next:
  - SQLite coordination is limited to workers on one host using the same local database file; multi-host deployments need a shared queue/database such as Redis plus a central event store.
  - No off-host backup or archive-retention policy is implemented. The archive database grows over time, and SQLite may retain freed pages in the live database file.

### US3 - Agent collectors with retry/backoff

**Status: Implemented for configured files and selected Windows event channels**

- Done:
  - Log-file collectors preserve byte offsets [agent/collectors.py](agent/collectors.py).
  - Rotation and truncated-file handling are implemented.
  - SQLite spool retains unsent events across restarts [agent/spool.py](agent/spool.py).
  - Sender retries 503/network failures with exponential backoff [agent/sender.py](agent/sender.py).
  - Spool rows are deleted only after HTTP 200/202 acknowledgement.
  - On Windows, Security, System, and Application Event Logs are collected automatically; record-ID checkpoints are stored transactionally with each spooled event.
  - Complete-line and restart behavior are covered by focused tests (`python agent/test_*.py`).
  - Unified agent entry point [agent/agent.py](agent/agent.py) starts configuration, collectors, and sender together.
  - Verified authenticated live Kali ingestion through Tailscale HTTPS and remote Windows agent ingestion through Tailscale; the remote Windows agent delivered Application events with `202 Accepted` and its spool drained to zero.
  - Previously verified local elevated Windows collection from Security, System, and Application channels. Recheck Security and System explicitly on each remote Windows host; a zero spool alone does not prove that every channel produced an event.
- Missing / next:
  - Windows Event Log collection is limited to Security, System, and Application; other channels are not discovered.
  - File sources remain explicitly configured; there is no directory scanning or centralized agent configuration/update management.
  - Reading the Windows Security channel requires suitable permissions, typically an elevated agent.

### US4 - Enrichment, GeoIP & Alert Deduplication

**Status: Implemented**

- Done:
  - Raw-message IPv4 extraction, private/Tailscale handling, and GeoIP lookup when `geoip2` and a GeoLite2 City database are available in [receiver/enrich.py](receiver/enrich.py).
  - Country names are returned for public IPs found in the database; private addresses are marked `private`.
  - Live rule alerts are deduplicated by rule and source IP for 60 seconds; alert and deduplication state are stored in SQLite and survive receiver restarts.
- Setup:
  - Optional GeoIP enrichment requires `geoip2` and a MaxMind GeoLite2 City `.mmdb` database.
  - Create a free MaxMind account, download the GeoLite2 City MMDB, and place it at `data\GeoLite2-City.mmdb` (or another local path).
  - Set `SIEM_GEOIP_DB_PATH` to the full database path if it is not in the default location:
    ```powershell
    pip install geoip2
    $env:SIEM_GEOIP_DB_PATH = "E:\siem-data\GeoLite2-City.mmdb"
    ```
  - If `geoip2` is missing, the file is missing, or a lookup fails, enrichment continues gracefully and reports `geo_country=unknown` (private addresses report `private`).

### US5 - 8+ MITRE ATT&CK YAML detection rules

**Status: Live rule evaluation implemented**

- Done:
  - Ten YAML detection rules in [rules/](rules/) cover SSH, HTTP, FTP, sudo, Windows failed logons, Nikto, web 404, method enumeration, and port scanning.
  - Rules include severity, MITRE tactic and description metadata.
  - The receiver loads rules at startup and evaluates normalized events in the same SQLite transaction as event ingestion.
  - Raw-message normalization covers SSH/FTP and sudo authentication failures, Windows Security failed-logon Event ID 4625, and Apache/Nginx combined access logs; structured event fields remain supported.
  - Sudo and Windows brute-force rules group by source IP when present, then fall back to `agent_id` for local events without a remote address.
  - Alerts are persisted and available through `GET /alerts`; `python rules/test_rules_replay.py` sends synthetic events through live ingestion and verifies the eight scenarios in its replay (set `SIEM_INGEST_TOKEN` first). Focused tests cover the sudo and Windows brute-force rules.
  - When configured, a generic HTTP webhook receives alerts from a SQLite outbox committed with the alert. Failed deliveries retry with exponential backoff; an optional bearer token is supported.
- Missing / next:
  - Additional Windows Security event IDs and custom Nginx log formats need explicit parsers or structured event fields.
  - Delivery is at-least-once; webhook consumers should honor the stable `Idempotency-Key` header to avoid duplicates if the receiver restarts after a successful POST but before recording delivery.
  - Vendor-specific ticketing integrations and alert routing are not configured.

### US7 - Login-gated live dashboard with replay

**Status: Implemented**

- Dashboard login uses separately configured username/password credentials and a signed HttpOnly session cookie.
- The dashboard receives committed events and associated alerts over SSE; reconnects resume from the browser's last event ID, with `after_id` available for explicit replay.
- The light SOC dashboard includes summary cards, an hourly event chart, alert-rule summary, source breakdown, live feed, and an alert-source GeoIP map when coordinates are available.
- Charts update without animation as new events and alerts arrive.
- Configure `SIEM_DASHBOARD_USERNAME`, `SIEM_DASHBOARD_PASSWORD`, and `SIEM_DASHBOARD_SESSION_SECRET` as described in [receiver/README.md](receiver/README.md).
- Dashboard, synthetic rule-replay, GeoIP, Windows Event Log, and Kali log test steps are in [receiver/README.md](receiver/README.md); captures are in [screenshots/](screenshots/).