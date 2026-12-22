# SIEM Project

## User stories and implementation status

### US1 - Tailgate LAN + shared JSON schema

**Status: Partially satisfied**

- Done:
  - Shared event contract and validation rules exist in `shared/schema.py`.
  - Agent events include `agent_id`, `seq`, `ts_utc`, `source`, and `raw_msg`.
  - Agent and receiver components support HTTP communication on a LAN or localhost.
- Missing:
  - The receiver does not validate incoming payloads with `shared/schema.py`.
  - The FastAPI request model differs from the shared event contract.

### US2 - Async queue receiver + real-time DB

**Status: Satisfied**

- Done:
  - FastAPI asynchronous `/ingest` endpoint.
  - 10,000-event in-memory queue.
  - Background writer with 100-event batches and a 50 ms flush interval.
  - SQLite WAL storage and `/health` queue/database statistics.
  - Burst test delivered 300/300 HTTP requests successfully.
- Missing:
  - No evidence that a live external LAN host was used in the final test.

### US3 - Agent collectors with retry/backoff

**Status: Satisfied**

- Done:
  - Log-file collectors preserve byte offsets.
  - Rotation and truncated-file handling are implemented.
  - SQLite spool retains unsent events across restarts.
  - Sender retries 503/network failures with exponential backoff.
  - Spool rows are deleted only after HTTP 200/202 acknowledgement.
  - Complete-line and restart behavior are covered by focused tests.
- Missing:
  - No single agent entry point currently starts configuration, collectors, and sender together.

### US5 - 8+ MITRE ATT&CK YAML detection rules

**Status: Satisfied**

- Done:
  - Eight YAML detection rules cover SSH, HTTP, FTP, Nikto, web 404, method enumeration, and port scanning.
  - Rules include severity, MITRE tactic and description metadata.
  - Synthetic replay confirms that all eight rules trigger on matching events.
- Missing:
  - Rules are evaluated in a separate replay script rather than as a live receiver pipeline.
  - `window_seconds`, source-IP grouping and persistent alert generation are not implemented.