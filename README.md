# SIEM Project

## Architecture & Component Pipeline

```
[ Agents ] ──HTTPS/localhost HTTP──> [ FastAPI /ingest: auth, validate, enrich ]
                                                   │
                                  [ Per-worker queue + live YAML rule evaluation ]
                                                   │
                             [ SQLite events, observations, alerts, webhook outbox ]
                                     ▲                                │
                              [ YAML rules ]                         ▼
                                                   [ Optional webhook worker ]

                           GET /health and GET /alerts read receiver status/data
```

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
  - Expired live events are archived daily after 90 days to `receiver/archive/events_archive.db`, then removed from the live `events` table.
  - Live health check on 2026-12-24 returned `status=ok` with `queue_depth=0`.
- Missing / next:
  - A commit whose response is lost can be retried and stored twice; idempotent event keys are a future improvement.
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

**Status: Partial**

- Done:
  - Raw-message IPv4 extraction, private/Tailscale handling, and GeoIP lookup when `geoip2` and a GeoLite2 City database are available in [receiver/enrich.py](receiver/enrich.py).
  - Country names are returned for public IPs found in the database; private addresses are marked `private`.
  - Live rule alerts are deduplicated by rule and source IP for 60 seconds; alert and deduplication state are stored in SQLite and survive receiver restarts.
- Missing / next:
  - GeoIP data is an external optional dependency; document its acquisition, update, and configured path. Missing data or the library results in `unknown`.

### US5 - 8+ MITRE ATT&CK YAML detection rules

**Status: Live rule evaluation implemented**

- Done:
  - Eight YAML detection rules in [rules/](rules/) cover SSH, HTTP, FTP, Nikto, web 404, method enumeration, and port scanning.
  - Rules include severity, MITRE tactic and description metadata.
  - The receiver loads rules at startup and evaluates normalized events in the same SQLite transaction as event ingestion.
  - Alerts are persisted and available through `GET /alerts`; `python rules/test_rules_replay.py` sends synthetic events through live ingestion and verifies all eight rules (set `SIEM_INGEST_TOKEN` first).
  - When configured, a generic HTTP webhook receives alerts from a SQLite outbox committed with the alert. Failed deliveries retry with exponential backoff; an optional bearer token is supported.
- Missing / next:
  - Raw-message normalization currently supports SSH/FTP authentication failures and Apache-style access lines; other event types need structured fields or additional parsers.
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