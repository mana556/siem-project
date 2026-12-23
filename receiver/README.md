# US2 — Async Queue Receiver & Real-Time DB

FastAPI ingestion service backed by an in-memory `asyncio.Queue` and a single WAL-mode SQLite writer coroutine so `POST /ingest` never blocks and monotonic IDs increment without lock errors.

## Local development (from repo root)
```powershell
pip install -r receiver/requirements.txt
$env:SIEM_INGEST_TOKEN = "<same-long-random-secret-on-agent-and-receiver>"
python -m uvicorn receiver.app:app --host 127.0.0.1 --port 8000
```

Set the same `SIEM_INGEST_TOKEN` in the receiver, each agent, and burst-test
process. `POST /ingest` requires `Authorization: Bearer <token>`; if the
receiver token is missing, ingestion returns `503`, and missing or incorrect
tokens return `401`. `/health` remains unauthenticated.

## HTTPS over Tailscale (recommended)

Keep Uvicorn bound to loopback as shown above. In a second terminal on the
receiver machine, run:

```powershell
tailscale serve 8000
```

Tailscale Serve prints an HTTPS URL for the tailnet, for example
`https://receiver.example-tailnet.ts.net`. Set the agent's `host_url` to
`https://<printed-hostname>/ingest`. Tailscale Serve requires MagicDNS and
HTTPS certificates to be enabled for the tailnet; its access controls apply
to the served endpoint. Tailscale certificate hostnames are published in
Certificate Transparency logs, so choose a non-sensitive machine name.

## Direct LAN HTTPS

For a direct LAN connection, run Uvicorn with a certificate and key issued for
the exact DNS name used by agents:

```powershell
python -m uvicorn receiver.app:app --host 0.0.0.0 --port 8000 `
  --ssl-certfile "C:\path\to\receiver.crt" `
  --ssl-keyfile "C:\path\to\receiver.key"
```

The agent must trust that certificate's issuing CA and verify the matching
hostname. Put the CA certificate on the agent and set `tls_ca_file` to its path
in `agent/config.json` if the CA is not already trusted by the operating
system. Never disable certificate verification or commit private keys,
certificates, or tokens.
