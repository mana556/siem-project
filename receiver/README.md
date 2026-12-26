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

## Live Windows agent check

For a remote Windows agent over Tailscale, keep Uvicorn bound to `127.0.0.1`
and run `tailscale serve 8000` in a separate terminal. Keep the Serve terminal
open while testing; its HTTPS URL proxies to the local receiver. Set the remote
agent's `host_url` to that URL with `/ingest` appended, for example
`https://skinwalker.tailnet-name.ts.net/ingest`. The remote Windows machine
must be signed in to the same authorized tailnet.

Set `SIEM_INGEST_TOKEN` in the receiver and agent process environments using a
private method. Do not put the token in `agent/config.json`, source control, or
chat. On the remote Windows machine, run PowerShell as Administrator so the
agent can read the Security channel, then start `python agent\agent.py`.
Windows agents collect Security, System, and Application channels by default.
Set `sources` to an empty list in the agent configuration if the test should
collect Windows events only.

After the agent starts, create harmless test events for Application and System
from an elevated PowerShell. Use distinct source names:

```powershell
eventcreate /L APPLICATION /T INFORMATION /ID 121 /SO SIEMRemoteAppCheck /D "SIEM remote Application check"
eventcreate /L SYSTEM /T INFORMATION /ID 122 /SO SIEMRemoteSystemCheck /D "SIEM remote System check"
```

Confirm the receiver logs `202 Accepted` and an `[INGEST]` entry for the remote
agent. The event message should identify `channel=Application` or
`channel=System`. For Security, observe a routine event while the elevated
agent is running; do not generate failed logons as a test. The agent's
`lines waiting in spool: 0` confirms there is no queued backlog, but check
receiver entries to confirm which channels produced events.

From the remote machine, `GET https://<tailnet-host>/health` checks Tailscale
reachability; it does not check ingest authentication. A successful authenticated
event should receive `202 Accepted`. `401` indicates a token mismatch, while
`503` can mean receiver ingestion authentication is not configured.

## Live rules and alerts

The receiver loads YAML rules from `rules\` at startup. Raw-message normalization
supports SSH/FTP and sudo authentication failures, Windows Security failed-logon
Event ID 4625, and Apache/Nginx combined access lines. Events may also supply
normalized fields such as `event_type`, `service`, `status_code`, and `dst_port`.
Rule observations, alerts, and the 60-second per-rule/per-source-IP
deduplication state are stored in SQLite.

Rules group by `source_ip` by default. A rule can specify
`group_by: [source_ip, agent_id]` to use the agent as a fallback when a local
event has no source IP. These fallback alerts show `src_ip: "unknown"` and
include the grouping agent in the alert detail.

List recent alerts with:
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/alerts"
```

## US7 — Login-gated live dashboard

The receiver serves a browser dashboard at `http://127.0.0.1:8000/dashboard`.
Configure its independent login before starting the receiver:

```powershell
$env:SIEM_DASHBOARD_USERNAME = "analyst"
$env:SIEM_DASHBOARD_PASSWORD = "<private dashboard password>"
$env:SIEM_DASHBOARD_SESSION_SECRET = "<long random signing secret>"
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000
```

The dashboard uses an HttpOnly, SameSite=Strict, signed session cookie and a
same-origin SSE stream. Keep the receiver loopback-bound and use the existing
HTTPS/Tailscale guidance before accessing it remotely. The stream accepts
`/api/stream?after_id=<event-id>` and honors `Last-Event-ID` on reconnects;
events and any alerts created by those events are replayed from SQLite. Two
logged-in tabs receive the same committed event stream independently. Chart.js
and Leaflet are loaded from public CDNs; OpenStreetMap provides map tiles. The
dashboard summarizes the last 24 hours. The origin map shows only alert-
triggering sources with GeoIP coordinates; it remains empty when GeoIP data is
unavailable or no alerting source has coordinates.

### Test the dashboard and detection rules

Use separate PowerShell terminals from the repository root. For a local-only test,
use the same test ingest token in each terminal; do not use or commit a
production token.

**Terminal 1 — receiver and dashboard:**
```powershell
$env:SIEM_INGEST_TOKEN = "<same-local-test-token>"
$env:SIEM_DASHBOARD_USERNAME = "analyst"
$env:SIEM_DASHBOARD_PASSWORD = "<private dashboard password>"
$env:SIEM_DASHBOARD_SESSION_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(32))")
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/dashboard` in two tabs and sign in to each.

**Terminal 2 — replay synthetic events through the real `/ingest` pipeline:**
```powershell
$env:SIEM_INGEST_TOKEN = "<same-local-test-token>"
python rules\test_rules_replay.py
```

The replay sends 96 synthetic events and should report `Replayed 96/96 events`
and alerts for the configured rules. Both dashboard tabs should show the events
and alerts, and the severity chart should update. To check SSE reconnect replay,
put one tab offline in browser developer tools, run the replay again, then
restore the tab's connection; it should receive the events it missed.

### Test the GeoIP attacker map

GeoIP enrichment is optional. To enable it:

1. Install the Python package:
   ```powershell
   pip install geoip2
   ```
2. Create a MaxMind account, download **GeoLite2 City** in MMDB format, and
   extract a local copy of `GeoLite2-City.mmdb`.
3. Place it at `data\GeoLite2-City.mmdb` from the repository root, or set:
   ```powershell
   $env:SIEM_GEOIP_DB_PATH = "E:\siem-data\GeoLite2-City.mmdb"
   ```

The default path is `data\GeoLite2-City.mmdb`. Do not commit the database file.
Missing `geoip2`, a missing database, or a failed lookup is non-fatal: public
IPs fall back to `geo_country=unknown`, and private/Tailscale addresses use
`geo_country=private`.

With the local receiver running, send 12 synthetic SSH-failure events for a
test source IP. This posts only to the loopback receiver; it does not connect
to or probe the address in the events:
```powershell
$headers = @{ Authorization = "Bearer <same-local-test-token>" }
for ($i = 1; $i -le 12; $i++) {
    $port = 42000 + $i
    $payload = @{
        agent_id = "geoip-map-test"
        seq = $i
        ts_utc = (Get-Date).ToUniversalTime().ToString("o")
        source = "auth.log"
        raw_msg = "sshd: Failed password for test from 77.111.246.57 port $port ssh2"
        event_type = "auth_failure"
        service = "ssh"
        source_ip = "77.111.246.57"
        src_ip = "77.111.246.57"
    }
    $body = @{
        host = "geoip-map-test"
        source = "auth.log"
        severity = "info"
        payload = $payload
    } | ConvertTo-Json -Depth 6
    Invoke-RestMethod -Uri "http://127.0.0.1:8000/ingest" `
        -Method Post -Headers $headers -ContentType "application/json" `
        -Body $body | Out-Null
}
```

Twelve events exceed the SSH rule's 10-event threshold, creating an alert so
the alert-origin map can display its GeoIP point. The location is approximate;
the local GeoLite2 database used for this test returned a U.S. location without
a city. If no marker appears, check GeoIP configuration and that the alert was
created. The existing 60-second alert deduplication can suppress a repeat
alert for the same source IP.

Captures from the local replay and GeoIP test are in
[screenshots/](../screenshots/): [rule replay](../screenshots/01-rule-replay.png)
and [requested IP location](../screenshots/02-requested-ip-location.png).

### Test real Windows Event Logs

This test sends harmless Application and System information events from the
Windows Event Log. See [agent/README.md](../agent/README.md) for agent setup.
In `agent\config.json`, use `host_url` `http://127.0.0.1:8000/ingest`, set
`sources` to `[]` for Windows-only collection, and leave
`windows_event_channels` set to `["Security", "System", "Application"]`.

**Terminal 3 — agent:** Start an elevated PowerShell after the receiver is
running, before creating the test events. On its first run, the agent bookmarks
the current end of each channel so it does not replay the existing log.
```powershell
$env:SIEM_INGEST_TOKEN = "<same-local-test-token>"
python agent\agent.py
```

**In another elevated PowerShell — create harmless events:**
```powershell
eventcreate /L APPLICATION /T INFORMATION /ID 121 /SO SIEMDashboardTest /D "Harmless SIEM dashboard test"
eventcreate /L SYSTEM /T INFORMATION /ID 122 /SO SIEMDashboardTest /D "Harmless SIEM dashboard test"
```

After a few seconds, confirm the events appear in the dashboard's Live events
feed and the agent spool drains. These information events test Windows
collection and dashboard delivery; they are not expected to trigger alerts
because the current detection rules do not parse Windows Event IDs. Security
channel access generally requires an elevated agent; do not generate failed
logons just to test collection.

### Test real Kali logs

This test sends actual local syslog and authentication log entries from a Kali
machine to the receiver. Keep the receiver loopback-bound. With it running on
the receiver PC, start Tailscale Serve in another PC terminal:
```powershell
tailscale serve 8000
```

Use the HTTPS hostname printed by Tailscale Serve as the Kali agent's
`host_url`; do not use a remote plain-HTTP address. On Kali, install and start
the log services, and grant the agent read access to the log files:
```bash
sudo apt install -y rsyslog openssh-server
sudo systemctl enable --now rsyslog ssh
sudo usermod -aG adm "$USER"
```

Log out and back in after adding the user to `adm`. Configure the Kali
`agent/config.json` with the Tailscale HTTPS URL and file sources:
```json
{
  "agent_id": "kali-yourname",
  "host_url": "https://<tailscale-hostname>/ingest",
  "sources": [
    {"name": "auth.log", "path": "/var/log/auth.log"},
    {"name": "syslog", "path": "/var/log/syslog"}
  ],
  "state_db": "agent_state.db",
  "batch_size": 50,
  "backoff_min": 1,
  "backoff_max": 30,
  "request_timeout": 5,
  "tls_ca_file": null
}
```

Start the agent before generating test entries; on first run, file collectors
start at the end of each file:
```bash
export SIEM_INGEST_TOKEN='<same-local-test-token>'
python3 agent.py
```

In another Kali terminal, write harmless new entries:
```bash
logger "SIEM Kali dashboard check $(date -Is)"
sudo ls /tmp
```

After a few seconds, confirm the new events appear in the dashboard and the
agent spool drains. These checks verify log collection and delivery; they do
not necessarily trigger a detection alert. The agent's Kali setup is also
described in [agent/README.md](../agent/README.md).

### Optional durable HTTP webhook

Set these variables in the receiver's PowerShell session before starting Uvicorn. Alerts generated while the webhook is configured are added to a SQLite outbox in the same transaction as the alert; the background worker retries non-2xx and network failures with exponential backoff from 1 second up to 5 minutes. The `Authorization` header is omitted unless a bearer token is configured.

```powershell
$env:SIEM_INGEST_TOKEN = "<same-long-random-secret-on-agent-and-receiver>"
$env:SIEM_ALERT_WEBHOOK_URL = "https://your-webhook.example/siem-alerts"
$env:SIEM_ALERT_WEBHOOK_BEARER_TOKEN = "<keep this secret; do not commit it>"
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000
```

The JSON body contains the persisted alert fields (`id`, `rule_id`, `title`, `severity`, `mitre_tactic`, `src_ip`, `detail`, `triggered_at`, and `trigger_event_id`). Requests include a stable `Idempotency-Key` (`siem-alert-<id>`). Delivery is at-least-once, so webhook consumers should deduplicate by that key. `/health` reports whether delivery is enabled plus pending and delivered counts. Without `SIEM_ALERT_WEBHOOK_URL`, no webhook attempts are made.

To smoke-test delivery, configure a webhook endpoint that you control, restart
the receiver with `SIEM_ALERT_WEBHOOK_URL` set, and run the synthetic rule
replay described above. Confirm `/health` reports
`alert_delivery.enabled` as `true`, the `delivered` count increases, and
`pending` returns to zero. Do not send real
SIEM alert data to a public test/request-bin service.
