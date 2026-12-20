# US2 — Async Queue Receiver & Real-Time DB

FastAPI ingestion service backed by an in-memory `asyncio.Queue` and a single WAL-mode SQLite writer coroutine so `POST /ingest` never blocks and monotonic IDs increment without lock errors.

## Setup & Run (from repo root)
```powershell
pip install -r receiver/requirements.txt
uvicorn receiver.app:app --host 0.0.0.0 --port 8000