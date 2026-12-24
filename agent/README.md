# Agent (US3) - quick start and demo

The agent reads log files, numbers each line, keeps it in a local queue on disk, and sends it to the Host's `POST /ingest`. A line is deleted from the queue only after the Host confirms it, so a Host outage loses nothing.

Python 3, standard library only (no `pip install` for the agent).

The agent authenticates each `POST /ingest` with a Bearer token read from the
`SIEM_INGEST_TOKEN` environment variable. Set it to the same value used by the
receiver before starting the agent. Remote `host_url` values must use HTTPS;
the sender verifies certificates and hostnames by default. Plain HTTP is
accepted only for localhost/loopback. Set `tls_ca_file` in `config.json` only
when using a private CA that is not already trusted by the agent machine.

## Folder map

```
siem-project/
├── agent/                    the agent (this is what runs on each machine)
│   ├── agent.py              starts collectors + sender
│   ├── collectors.py         reads log files (bookmark, rotation, complete lines only)
│   ├── windows_event_collector.py  reads selected Windows Event Log channels
│   ├── spool.py              local SQLite queue: seq numbers + read positions
│   ├── sender.py             POST + retry/backoff + ack
│   ├── config.py             loads config.json
│   ├── config.example.json   template (copy to config.json, which is git-ignored)
│   └── test_*.py             one test per component
├── simulator/
│   └── make_lines.py         writes fake log lines for demos
├── eval/
│   ├── check_gaps.py         looks for missing seq numbers in the Host database
│   └── show_last.py          prints the last events stored by the Host
├── receiver/                 the Host (US2, Amine)
└── scripts/
    ├── run_receiver.bat      starts the Host from the right folder
    ├── run_agent.bat         starts the agent from the right folder
    └── reset_demo.bat        clears demo data (stop the agent and receiver first)
```

## One-time setup (Windows PC)

```powershell
copy agent\config.example.json agent\config.json      # set "agent_id" to your name
mkdir agent\test_logs
type nul > agent\test_logs\auth.log
pip install -r receiver\requirements.txt
```
For the Windows simulated-log demo, set `sources` in `agent\config.json` to:
```json
"sources": [
  {"name": "auth.log", "path": "test_logs/auth.log"}
]
```

### Windows Event Log collection

On Windows, the agent automatically collects the `Security`, `System`, and `Application` channels configured in `windows_event_channels`. The first run bookmarks each channel's latest record to avoid replaying the entire existing log; later events are stored in the local spool with their record-ID checkpoint. The agent uses the built-in PowerShell `Get-WinEvent` command and needs no extra Python package.

For a Windows-only setup, set `"sources": []` if you do not also want file collectors. To change the selected channels, edit `windows_event_channels` in `agent\config.json`. Kali/Linux agents ignore Windows channels and continue using configured file sources.

Reading the `Security` channel requires appropriate Windows permissions, typically running the agent elevated. If access is denied, the agent reports the channel error and retries with backoff; the other channels and file collectors continue independently.

Tailscale Serve does not require opening the receiver's loopback port in the
Windows firewall. For direct LAN HTTPS, allow the TLS port only from specific
trusted LAN addresses; do not expose an unencrypted remote HTTP port. Remote
agents must use the receiver's HTTPS URL in `host_url`.

## Demo A: everything on the PC (simulated log)

Three terminals, all at the repo root. Use the same long random token in the
receiver and agent terminals.

| Terminal | Commands |
|---|---|
| 1 - Host | `$env:SIEM_INGEST_TOKEN = '<same-local-secret>'`<br>`python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000` |
| 2 - Agent | `$env:SIEM_INGEST_TOKEN = '<same-local-secret>'`<br>`python agent\agent.py` |
| 3 - Test | `python simulator\make_lines.py 20` |

Then in terminal 3:
```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
python eval\check_gaps.py
python eval\show_last.py 5
```
Expected: `count=20` and `first=1 last=20 ... MISSING=0`.

### The proof: the Host goes down

1. Terminal 1: press `Ctrl+C` (Host stopped).
2. Terminal 3: `python simulator\make_lines.py 30 "while host down"`.
3. Terminal 2 prints `Host problem (retry): retry in ...s, 30 lines waiting`, with growing waits.
4. Terminal 1: `.\scripts\run_receiver.bat` (do not reset the data).
5. Wait up to 30 seconds, then `python eval\check_gaps.py`: `first=1 last=50 ... MISSING=0`.

## Demo B: real Linux logs from a Kali VM

**PC side**
```powershell
$env:SIEM_INGEST_TOKEN = "<same-long-random-secret-on-agent-and-receiver>"
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000
```
In a second PC terminal, run `tailscale serve 8000` and copy the HTTPS URL it
prints. Configure the Kali agent to use that hostname; do not use the PC's
plain HTTP NAT address for ingestion.

**Kali side (once)**
```bash
sudo apt install -y rsyslog openssh-server          # creates /var/log/auth.log and /var/log/syslog
sudo systemctl enable --now rsyslog ssh
sudo usermod -aG adm $USER                          # permission to read /var/log (log out and in)
mkdir -p ~/agent && cd ~/agent
# get the 6 files: agent.py collectors.py spool.py sender.py config.py config.example.json
# (for example from the PC: run `python -m http.server 8000` inside the PC's agent folder,
#  then on Kali: curl -sO http://10.0.2.2:8000/<file> for each file; stop that server afterwards)
cp config.example.json config.json
nano config.json
```
`config.json` on Kali:
```json
{
  "agent_id": "kali-yourname",
  "host_url": "https://<printed-tailscale-hostname>/ingest",
  "sources": [
    {"name": "auth.log",      "path": "/var/log/auth.log"},
    {"name": "syslog",        "path": "/var/log/syslog"},
    {"name": "web",           "path": "/var/log/apache2/access.log"}
  ],
  "state_db": "agent_state.db",
  "batch_size": 50,
  "backoff_min": 1,
  "backoff_max": 30,
  "request_timeout": 5,
  "tls_ca_file": null
}
```
(Remove the `web` line if Apache is not installed.)
Keep `tls_ca_file` as `null` for the publicly trusted Tailscale Serve
certificate. Set it to a PEM CA path only for a private certificate authority.

**Kali side (each demo)**
```bash
export SIEM_INGEST_TOKEN='<same-long-random-secret-on-agent-and-receiver>'
curl https://<printed-tailscale-hostname>/health
cd ~/agent && python3 agent.py          # terminal 1: leave running
```
In a second Kali terminal, create real events:
```bash
ssh fakeuser@localhost                  # wrong password
logger "hello from syslog"
sudo ls
curl http://localhost/does-not-exist    # if Apache is installed
```
**Back on the PC**
```powershell
python eval\show_last.py 10
python eval\check_gaps.py
```

## Reset between demos

Stop the agent and the receiver first, then:
```powershell
.\scripts\reset_demo.bat
```
On Kali: stop the agent and delete `~/agent/agent_state.db*`. Deleting it restarts `seq` at 1, so always reset the Host database at the same time.

## Troubleshooting (errors we actually met)

| Message | Cause | Fix |
|---|---|---|
| `No module named 'receiver'` | `uvicorn` run outside the repo root | Use `.\scripts\run_receiver.bat` |
| `Add-Content ... utilisé par un autre processus` | PowerShell cannot write to a file the agent is reading | Use `simulator\make_lines.py` |
| `cannot import name 'Spool'` or `SyntaxError` at the end of a file | The file was pasted incompletely or not saved | Replace the whole file, `Ctrl+S`, run `python -m py_compile <file>` |
| `ssh: connect to host localhost port 22: Connection refused` | SSH server not running on Kali | `sudo systemctl start ssh` |
| `/var/log/auth.log: No such file` | Kali logs only to the journal | `sudo apt install -y rsyslog` |
| Agent says `sending to http://<PC_IP>:8000/ingest` | Remote HTTP is not allowed | Use the HTTPS URL printed by `tailscale serve` |
| Agent gets a TLS verification error | Hostname or certificate is not trusted | Use the exact Tailscale HTTPS hostname, or configure a trusted private CA |
| `Permission denied` on `/var/log/...` | User not in group `adm` | `sudo usermod -aG adm $USER`, log out and in |
| `git clone` asks for a password and fails | The repository is private | Use a personal access token, or copy the files as above |
| Nothing appears in the database | Agent not started yet, or it started after the lines were written (it starts at the end of each file on its first run) | Start the agent first, then create the events |

## What to say in a demo (30 seconds)

> The agent reads log lines, gives each one a sequence number and stores it in a local queue on disk before sending. A line is deleted only after the Host confirms it. If the Host is down, the agent retries with growing delays, and when the Host is back, the database holds every number with no gap.
