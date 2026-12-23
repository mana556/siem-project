# SIEM Project

## Architecture & Component Pipeline

```
[ Agents (Kali/Windows) ] ──(verified HTTPS / localhost HTTP)──> [ Receiver FastAPI (/ingest) ]
                                                                 │
                                                   [ In-Memory Async Queue ]
                                                                 │
                                                        [ SQLite WAL Database ]
                                                                 │
                                                 [ Enrichment & Deduplication ]
                                                 ([receiver/enrich.py](receiver/enrich.py))
                                                                 │
                                                   [ MITRE ATT&CK Detection Rules ]
                                                   ([rules/](rules/) & [test_rules_replay.py](rules/test_rules_replay.py))
```

## User stories and implementation status

### US1 - Tailgate LAN + shared JSON schema

**Status: Satisfied**

- Done:
  - Shared event contract and validation rules exist in [shared/schema.py](shared/schema.py).
  - Agent events include `agent_id`, `seq`, `ts_utc`, `source`, and `raw_msg`.
  - Optional `src_ip`, `geo_country`, `geo_city`, `geo_lat`, and `geo_lon` fields cover receiver enrichment.
  - `POST /ingest` requires `SIEM_INGEST_TOKEN`; remote agent URLs must use certificate-verified HTTPS. HTTP is allowed only on loopback.
  - Tailscale Serve can provide HTTPS in front of a loopback-only receiver.

### US2 - Async queue receiver + real-time DB

**Status: Satisfied**

- Done:
  - FastAPI asynchronous `/ingest` endpoint in [receiver/app.py](receiver/app.py).
  - 10,000-event in-memory queue.
  - Background writer with 100-event batches and a 50 ms flush interval.
  - SQLite WAL storage and `/health` queue/database statistics.
  - Burst test delivers 300 events with the shared token (`SIEM_INGEST_TOKEN`); remote test URLs must use HTTPS.

### US3 - Agent collectors with retry/backoff

**Status: Satisfied**

- Done:
  - Log-file collectors preserve byte offsets [agent/collectors.py](agent/collectors.py).
  - Rotation and truncated-file handling are implemented.
  - SQLite spool retains unsent events across restarts [agent/spool.py](agent/spool.py).
  - Sender retries 503/network failures with exponential backoff [agent/sender.py](agent/sender.py).
  - Spool rows are deleted only after HTTP 200/202 acknowledgement.
  - Complete-line and restart behavior are covered by focused tests (`python agent/test_*.py`).
  - Unified agent entry point [agent/agent.py](agent/agent.py) starts configuration, collectors, and sender together.
  - Successfully verified live across a distributed environment (Kali Linux agent ➔ Tailscale ➔ Windows host receiver).

### US4 - Enrichment, GeoIP & Alert Deduplication

**Status: Satisfied**

- Done:
  - GeoIP lookup, private/Tailscale IP handling, and raw message IP extraction in [receiver/enrich.py](receiver/enrich.py).
  - `AlertDeduplicator` suppresses repeated alerts with the same rule and source IP inside a configurable time window (60s).

### US5 - 8+ MITRE ATT&CK YAML detection rules

**Status: Satisfied**

- Done:
  - Eight YAML detection rules in [rules/](rules/) cover SSH, HTTP, FTP, Nikto, web 404, method enumeration, and port scanning.
  - Rules include severity, MITRE tactic and description metadata.
  - Synthetic replay (`python rules/test_rules_replay.py`) confirms that all eight rules successfully trigger on matching events.