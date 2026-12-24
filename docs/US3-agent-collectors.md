# US3 - Agent collectors with retry/backoff

| | |
|---|---|
| **Project** | siem-project (SOC Lite) |
| **Task** | US3 - Agent collectors with retry/backoff |
| **Branch** | `feature/us3-agent-collectors` |
| **Language** | Python 3 (standard library only, no external package) |
| **Status** | Kali file collection and Windows Security Event 4625 were verified before adding required Bearer authentication and remote HTTPS; secure-path end-to-end verification remains |

---

## 1. Objective

**User story:** As an Agent Dev, I want Linux `auth.log` / `syslog` and web/app collectors with retry/backoff so disconnects do not lose logs.

**Acceptance criterion:** Stopping the Host briefly and restarting it leaves **zero `seq` gaps** in the database.

In one sentence: *the agent reads log lines from a machine and sends them to the Host, and never loses a line, even if the Host goes down for a while.*

---

## 2. Solution overview

```
 log file ────────────────► file collector ─────┐
 Windows Event Log channel ► event collector ───┴► SPOOL (SQLite) ► SENDER ──HTTPS/Bearer──► Host
                             collectors.py       spool.py           sender.py
                                       all started by agent.py
```

The agent never sends a line straight from the log file. Every line first goes into a **local queue on disk (the spool)**, with a sequence number. The sender takes lines from the spool, and a line is deleted only after the Host confirms it.

**Analogy:** a postman who writes every letter in a notebook before delivering it, and crosses a letter out only when the office signs for it. If the office is closed, the notebook simply gets longer.

---

## 3. Components

| File | Role |
|---|---|
| `agent/collectors.py` | **Reader.** Follows one log file, reads only complete lines, saves its position, handles log rotation |
| `agent/windows_event_collector.py` | Reads selected Windows Event Log channels using built-in PowerShell `Get-WinEvent`; stores record-ID checkpoints |
| `agent/spool.py` | **Notebook.** SQLite queue with sequence numbers and file/event-log checkpoints |
| `agent/sender.py` | **Mailman.** Sends spooled lines to the Host, retries with exponential backoff, deletes a line after the Host confirms it |
| `agent/agent.py` | **Starter.** Loads the configuration and starts the collectors and the sender |
| `agent/config.py` | Loads `agent/config.json` (with defaults) |
| `agent/config.example.json` | Template of the settings (committed). The real `config.json` is git-ignored |
| `agent/check_gaps.py` | **Inspector.** Checks the receiver database for missing `seq` values |
| `agent/make_lines.py` | Test helper: appends fake lines to the test log |
| `agent/test_spool.py`, `test_collectors.py`, `test_sender.py` | One test script per component |

---

## 4. How "zero gaps" is guaranteed

| Rule | Where | Why it matters |
|---|---|---|
| `seq` is assigned **when the line is read** and saved on disk | `spool.py` (`INTEGER PRIMARY KEY AUTOINCREMENT`) | The number exists before any network attempt. SQLite never reuses a number, even after deletes or restarts. |
| The line and the new read position are saved in **one transaction** | `Spool.add()` | A crash cannot lose a line (offset saved, line not) or read it twice (line saved, offset not) |
| A line is deleted **only after a 200/202** from the Host | `Spool.ack()` called by `Sender` | Unconfirmed lines stay in the spool and are resent |
| Resent lines keep the **same `seq`** | spool | The Host can recognize them |
| Windows event and record-ID checkpoint are committed together | `Spool.add_with_checkpoint()` | Restarting does not skip an event that was already checkpointed |
| Lines are sent **oldest first**, and the sender stops at the first failure | `Sender.run()` | Order is preserved |
| SQLite in WAL mode with `synchronous=FULL` | `Spool.__init__` | Data is really written to disk, crash safe |

### Collector details

| Situation | Behaviour |
|---|---|
| New complete line | Read it, store it with the new position |
| Half-written line (no end of line yet) | Not read, waits until complete |
| Agent restarts | Continues from the saved position (same inode), nothing read twice |
| Log rotated (new inode) or truncated | Finishes the old file, then starts the new one from the beginning |
| First run ever | Starts at the end of the file (only new events), unless `from_start` is true |
| File does not exist yet | Waits for it to appear |
| First Windows Event Log run | Saves the newest record ID; subsequent polls collect newer records, avoiding a large historical backfill |
| Windows channel is inaccessible | Reports the error and retries with backoff; other collectors continue |

---

## 5. Data format

### What the receiver accepts (US2, `POST /ingest`)

```json
{
  "host": "...",
  "source": "...",
  "severity": "...",
  "payload": { "...": "..." }
}
```
It answers **202** after the event batch commits to SQLite, **503** when the queue is full or the database write fails, and **422** when the format is wrong. Any other top-level field is ignored.

Every ingestion request must include `Authorization: Bearer <token>`. Set
`SIEM_INGEST_TOKEN` to the same secret in the receiver and agent environments;
the receiver returns `503` if its token is not configured and `401` for a
missing or invalid request token. Remote receivers require HTTPS; HTTP is
permitted only for localhost/loopback.

### What the agent sends

```json
{
  "host": "malek-pc",
  "source": "auth.log",
  "severity": "info",
  "payload": {
    "agent_id": "malek-pc",
    "seq": 42,
    "ts_utc": "2026-12-20T21:40:01.123456Z",
    "source": "auth.log",
    "raw_msg": "Dec 20 21:40:01 kali sshd[1234]: Failed password for fakeuser from 10.0.0.5 port 51214 ssh2"
  }
}
```
The US1 fields (`agent_id`, `seq`, `ts_utc`, `source`, `raw_msg`) are required
inside `payload`. The receiver adds optional first-class enrichment fields:
`src_ip`, `geo_country`, `geo_city`, `geo_lat`, and `geo_lon`. Older events
without these optional fields remain valid. `src_ip` is a valid IP address or
null; country/city are strings or null; latitude and longitude are finite
numbers in their respective geographic ranges. The agent sends the **raw line**
and does not parse it.

---

## 6. Retry / backoff rules

| Host answer | Agent action |
|---|---|
| **200 / 202** | Line delivered: delete it from the spool, reset the waiting time |
| **503**, other 5xx, 408, 429 | Host busy: keep the line, wait, retry |
| Connection refused, unreachable, timeout | Host down: keep the line, wait, retry |
| **401 / 403** | Authentication failed: keep the line, report the token issue, wait the maximum delay |
| TLS certificate verification failure | Keep the line, report the certificate issue, wait the maximum delay; verification is never bypassed |
| **Other 4xx** (for example 422) | Our format is wrong (a bug): keep the line, print an error, wait the maximum delay |

Waiting time: starts at `backoff_min` (1 s), **doubles** after each failure (1, 2, 4, 8, 16, 30...), capped at `backoff_max` (30 s), plus a random extra of up to 25 % (jitter) so several agents do not hit the Host together.

---

## 7. Configuration (`agent/config.json`)

```json
{
  "agent_id": "kali-yourname",
  "host_url": "http://127.0.0.1:8000/ingest",
  "sources": [
    {"name": "auth.log", "path": "/var/log/auth.log"},
    {"name": "syslog", "path": "/var/log/syslog"},
    {"name": "web", "path": "/var/log/apache2/access.log"}
  ],
  "windows_event_channels": ["Security", "System", "Application"],
  "state_db": "agent_state.db",
  "batch_size": 50,
  "backoff_min": 1,
  "backoff_max": 30,
  "request_timeout": 5,
  "tls_ca_file": null
}
```

| Field | Meaning |
|---|---|
| `agent_id` | Name of this agent (appears in every event) |
| `host_url` | Receiver URL; use HTTPS for remote hosts and HTTP only for localhost |
| `sources` | List of log files. `name` becomes the `source` field. Optional `"from_start": true` ingests existing content on first run |
| `windows_event_channels` | On Windows, automatically collect these selected channels. Supported: `Security`, `System`, `Application`. First run starts at each channel's latest record; Kali/Linux ignores this field |
| `state_db` | Local SQLite file (spool and positions). Keep it: deleting it restarts `seq` at 1 |
| `batch_size` | Lines taken from the spool per round |
| `backoff_min`, `backoff_max` | Retry waiting times in seconds |
| `request_timeout` | Seconds to wait for the Host's answer |
| `tls_ca_file` | Optional CA PEM file for a private HTTPS certificate authority; default public roots remain trusted |

Relative paths are resolved from the `agent/` folder.

---

## 8. How to run

### Local test (Windows, simulated log, receiver on the same PC)

```powershell
# one-time
Copy-Item agent\config.example.json agent\config.json
New-Item -ItemType Directory agent\test_logs -Force
New-Item agent\test_logs\auth.log -ItemType File -Force
pip install -r receiver/requirements.txt

# Terminal 1 - the Host
$env:SIEM_INGEST_TOKEN = "<same-local-secret-in-both-terminals>"
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000

# Terminal 2 - the agent
$env:SIEM_INGEST_TOKEN = "<same-local-secret-in-both-terminals>"
python agent\agent.py

# Terminal 3 - create log lines and check
python simulator\make_lines.py 20
Invoke-RestMethod http://127.0.0.1:8000/health
python agent\check_gaps.py
```

### On Kali (real logs)

```bash
sudo usermod -aG adm $USER        # permission to read /var/log (log out and in again)
cp agent/config.example.json agent/config.json
# edit agent/config.json: agent_id, host_url (HTTPS Tailscale Serve URL), sources (real log paths)
export SIEM_INGEST_TOKEN='<same-local-secret-as-receiver>'
python3 agent/agent.py
```
Generate real events: `ssh fakeuser@localhost` (wrong password), `curl http://localhost/does-not-exist`, `logger "hello"`.

---

## 9. Tests

| Test | What it checks | Expected result |
|---|---|---|
| `test_spool.py` | Numbering, batch, ack, offsets | `pending: 5`, `[1, 2, 3]`, `2`, last seq `6` (no reuse), offset `(1, 60)` |
| `test_collectors.py` | Complete lines only, restart without re-reading | `3`, `3`, `4`, then `4` after restart |
| `test_windows_event_collector.py` | Initial checkpoint and durable event/checkpoint updates | Three focused tests pass |
| `test_sender.py` | Retry/backoff against a fake Host that fails 3 times | Growing waits, then `received seqs: [1, 2, 3, 4, 5]`, `pending: 0` |
| `python -m unittest discover -s tests` | Agent pipeline, auth, TLS validation, and shared event schema | All tests pass |
| Full test with the real receiver | 20 lines reach the database | `count=20`, `first=1 last=20 unique=20 duplicates=0 MISSING=0` |

Result observed for the full test with the real receiver (normal flow):

```
agent=kali-yourname first=1 last=20 rows=20 unique=20 duplicates=0 MISSING=0
status queue_depth db
ok               0 @{count=20; min_id=1; max_id=20}
```

---

## 10. Acceptance test (Host stopped, then restarted)

| # | Action | Expected |
|---|---|---|
| 1 | Stop the receiver (`Ctrl+C`) | Receiver down |
| 2 | `python simulator\make_lines.py 30 "while host down"` | 30 new lines in the log |
| 3 | Watch the agent | `Host problem (retry): retry in ...s, 30 lines waiting`, with growing waits |
| 4 | Restart the receiver (without deleting its database) | Receiver back |
| 5 | Wait up to 30 s | `lines waiting in spool: 0` |
| 6 | `python agent\check_gaps.py` | `first=1 last=50 unique=50 ... MISSING=0` |

Result (paste your own terminal output here as evidence):

```
<paste the check_gaps.py output after the restart>
```

`MISSING=0` satisfies the acceptance criterion.

Gap check used (receiver stores `seq` inside the JSON payload):

```sql
SELECT json_extract(payload,'$.agent_id') AS agent,
       MIN(json_extract(payload,'$.seq')) AS first,
       MAX(json_extract(payload,'$.seq')) AS last,
       COUNT(DISTINCT json_extract(payload,'$.seq')) AS uniq
FROM events GROUP BY agent;
-- missing = last - first + 1 - uniq   (must be 0)
```

---

## 11. Known limits and suggested improvements

| Limit | Impact | Suggested improvement |
|---|---|---|
| No duplicate protection on the receiver | A retry after a lost answer can store a line twice (this is a duplicate, not a gap) | `UNIQUE(agent_id, seq)` and `INSERT OR IGNORE` |
| `seq` and `agent_id` are inside the JSON payload, not columns | Gap check needs `json_extract` | Add real `agent_id` and `seq` columns |
| One HTTP request per line | Fine for a lab, slow at high volume | Keep-alive connection or a batch endpoint |
| On the very first run the collector starts at the end of the file | Lines written while the agent was stopped **before it read its first line** are skipped | Save the starting offset on first open |
| A rejected line (4xx) blocks the queue behind it | Visible as repeated error messages | A dead-letter table for rejected lines |
| Windows Event Log collection is limited to Security, System, and Application | Other channels are not automatically discovered; Security usually needs elevated permissions | Add explicit channel selection and permission setup for deployment |
| File sources remain config-driven | New log files are not automatically discovered | Add narrowly scoped directory discovery if needed |
| Windows Security was verified end-to-end with Event 4625; System and Application delivery were not separately verified | Security collection requires an elevated agent; other channels still need a sample-event check | Verify sample events from the other configured channels if they are in scope |

---

## 12. Remaining work

- [x] Test real Kali `/var/log/auth.log` and `/var/log/syslog` delivery to the Host over Tailscale
- [ ] Verify Apache `/var/log/apache2/access.log` delivery if Apache is installed
- [x] Run the elevated Windows agent end-to-end and verify a Security Event 4625 reaches the receiver with channel, event ID, record ID, provider, timestamp, and message
- [ ] Verify sample events from `System` and `Application` reach the receiver if those channels are required
- [ ] Re-run Kali and Windows end-to-end checks with `SIEM_INGEST_TOKEN` and remote HTTPS through Tailscale Serve
- [ ] Set a real `agent_id` and reset the local state before the final run (delete `agent_state.db` and the receiver database)
- [ ] Discuss the suggested receiver improvements with the team (section 11)
- [ ] Merge the Pull Request after review

---

## 13. Repository layout (agent part)

```
siem-project/
└── agent/
    ├── agent.py
    ├── collectors.py
    ├── spool.py
    ├── sender.py
    ├── config.py
    ├── config.example.json      (config.json is git-ignored)
    ├── check_gaps.py
    ├── make_lines.py
    ├── test_spool.py
    ├── test_collectors.py
    └── test_sender.py
```
