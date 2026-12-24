# US2 — Async Queue Receiver & Real-Time DB

FastAPI ingestion service backed by a per-worker in-memory `asyncio.Queue` and a WAL-mode SQLite writer coroutine. Multiple Uvicorn workers on the same host may share one local SQLite database. `POST /ingest` returns `202 Accepted` only after the queued event batch commits; database write failures return `503` so agents can retry.

Each worker's queue is process-local. Events that have not received `202` are not durable at the receiver; agent retries cover that case. If the commit succeeds but the response is lost, a retry can create a duplicate event. SQLite is intended for same-host workers on a local disk, not a multi-host shared filesystem.

The receiver archives rows older than 90 days to `receiver/archive/events_archive.db` before deleting them from the live `events` table. Archival runs at startup and once per day. Archive rows are kept indefinitely; configure off-host backups separately.

## Local development (from repo root)
```powershell
pip install -r receiver/requirements.txt
$env:SIEM_INGEST_TOKEN = "<same-long-random-secret-on-agent-and-receiver>"
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000
```

`POST /ingest` requires `Authorization: Bearer <token>`. If the receiver token
is missing, ingestion returns `503`; a missing or invalid token returns `401`.
`/health` remains unauthenticated. Set the same `SIEM_INGEST_TOKEN` for the
receiver, every agent, and any ingestion test.

To use multiple receiver worker processes on the same host, point them to one absolute local database path and start Uvicorn with `--workers`:
```powershell
$env:SIEM_DB_PATH = (Join-Path $PWD "receiver\siem_events.db")
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000 --workers 2
```

## HTTPS for remote agents

Keep Uvicorn bound to loopback. On the receiver machine, expose it with
Tailscale Serve:

```powershell
tailscale serve 8000
```

Set remote agents' `host_url` to the HTTPS URL printed by Tailscale Serve,
ending in `/ingest`. MagicDNS and HTTPS certificates must be enabled for the
tailnet. Do not expose a remote plain-HTTP ingestion port.

For direct LAN HTTPS, use a certificate issued for the exact DNS hostname:

```powershell
python -m uvicorn receiver.app:app --host 0.0.0.0 --port 8000 `
  --ssl-certfile "C:\path\to\receiver.crt" `
  --ssl-keyfile "C:\path\to\receiver.key"
```

The agent must trust the issuing CA and verify the hostname. Set `tls_ca_file`
in `agent/config.json` when the CA is not already trusted by the operating
system. Never disable certificate verification or commit private keys,
certificates, or tokens.

## Live rules and alerts

The receiver loads YAML rules from `rules\` at startup. It evaluates supported raw SSH/FTP authentication failures and Apache access lines, as well as events carrying normalized fields such as `event_type`, `service`, `status_code`, and `dst_port`. Rule observations, alerts, and the 60-second per-rule/per-source-IP deduplication state are stored in SQLite.

List recent alerts with:
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/alerts"
```

### Optional durable HTTP webhook

Set these variables in the receiver's PowerShell session before starting Uvicorn. Alerts generated while the webhook is configured are added to a SQLite outbox in the same transaction as the alert; the background worker retries non-2xx and network failures with exponential backoff from 1 second up to 5 minutes. The `Authorization` header is omitted unless a bearer token is configured.

```powershell
$env:SIEM_INGEST_TOKEN = "<same-long-random-secret-on-agent-and-receiver>"
$env:SIEM_ALERT_WEBHOOK_URL = "https://your-webhook.example/siem-alerts"
$env:SIEM_ALERT_WEBHOOK_BEARER_TOKEN = "<keep this secret; do not commit it>"
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000
```

The JSON body contains the persisted alert fields (`id`, `rule_id`, `title`, `severity`, `mitre_tactic`, `src_ip`, `detail`, `triggered_at`, and `trigger_event_id`). Requests include a stable `Idempotency-Key` (`siem-alert-<id>`). Delivery is at-least-once, so webhook consumers should deduplicate by that key. `/health` reports whether delivery is enabled plus pending and delivered counts. Without `SIEM_ALERT_WEBHOOK_URL`, no webhook attempts are made.

Run the synthetic live-ingestion replay from the repository root to verify all eight rules:
```powershell
$env:SIEM_INGEST_TOKEN = "<same-long-random-secret-on-agent-and-receiver>"
python rules\test_rules_replay.py
```
