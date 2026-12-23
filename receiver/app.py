import asyncio
import contextlib
import hmac
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from receiver.db import get_stats, init_db, insert_batch
from receiver.enrich import enrich_event, AlertDeduplicator
from shared.schema import REQUIRED_FIELDS, validate as validate_agent_event

MAX_QUEUE_SIZE = 10_000
BATCH_SIZE = 100
FLUSH_INTERVAL_SEC = 0.05
INGEST_TOKEN = os.environ.get("SIEM_INGEST_TOKEN")


class EventIn(BaseModel):
    host: Optional[str] = "unknown"
    source: Optional[str] = "agent"
    severity: Optional[str] = "info"
    payload: Dict[str, Any] = Field(default_factory=dict)


event_queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=MAX_QUEUE_SIZE)
deduplicator = AlertDeduplicator(window_seconds=60)


async def db_writer(conn) -> None:
    batch: List[Dict[str, Any]] = []
    while True:
        try:
            item = await asyncio.wait_for(
                event_queue.get(), timeout=FLUSH_INTERVAL_SEC
            )
            batch.append(item)
            event_queue.task_done()

            while len(batch) < BATCH_SIZE and not event_queue.empty():
                batch.append(event_queue.get_nowait())
                event_queue.task_done()
        except asyncio.TimeoutError:
            pass

        if batch:
            await insert_batch(conn, batch)
            batch.clear()


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    conn = await init_db()
    app.state.db = conn
    writer_task = asyncio.create_task(db_writer(conn))
    try:
        yield
    finally:
        await event_queue.join()
        writer_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await writer_task
        await conn.close()


app = FastAPI(title="SIEM Async Queue Receiver", lifespan=lifespan)


def require_ingest_token(authorization: Optional[str] = Header(default=None)) -> None:
    if not INGEST_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion authentication is not configured.",
        )

    scheme, separator, supplied_token = (authorization or "").partition(" ")
    if (
        scheme.lower() != "bearer"
        or not separator
        or not hmac.compare_digest(
            supplied_token.encode("utf-8"),
            INGEST_TOKEN.encode("utf-8"),
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid Bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.get("/health")
async def health():
    stats = await get_stats(app.state.db)
    return {
        "status": "ok",
        "queue_depth": event_queue.qsize(),
        "db": stats,
    }


@app.post(
    "/ingest",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_ingest_token)],
)
async def ingest(event: EventIn):
    payload = event.payload
    if any(field in payload for field in REQUIRED_FIELDS):
        try:
            payload = validate_agent_event(payload).to_dict()
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    # Enrich event with IP extraction and GeoIP
    enriched_payload = enrich_event(payload) if isinstance(payload, dict) else payload

    record = {
        "received_at": datetime.now(timezone.utc).isoformat(),
        "host": event.host,
        "source": event.source,
        "severity": event.severity,
        "payload": enriched_payload,
    }
    
    # Print live incoming events with enrichment to host output
    print(f"[INGEST] agent_id={enriched_payload.get('agent_id')} seq={enriched_payload.get('seq')} source={enriched_payload.get('source')} src_ip={enriched_payload.get('src_ip')} country={enriched_payload.get('geo_country')} | msg={enriched_payload.get('raw_msg')}", flush=True)

    try:
        event_queue.put_nowait(record)
    except asyncio.QueueFull:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion queue is full; retry with backoff.",
        )
    return {"status": "queued", "queue_depth": event_queue.qsize()}