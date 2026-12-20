import asyncio
import contextlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from receiver.db import get_stats, init_db, insert_batch

MAX_QUEUE_SIZE = 10_000
BATCH_SIZE = 100
FLUSH_INTERVAL_SEC = 0.05


class EventIn(BaseModel):
    host: Optional[str] = "unknown"
    source: Optional[str] = "agent"
    severity: Optional[str] = "info"
    payload: Dict[str, Any] = Field(default_factory=dict)


event_queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=MAX_QUEUE_SIZE)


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


@app.get("/health")
async def health():
    stats = await get_stats(app.state.db)
    return {
        "status": "ok",
        "queue_depth": event_queue.qsize(),
        "db": stats,
    }


@app.post("/ingest", status_code=status.HTTP_202_ACCEPTED)
async def ingest(event: EventIn):
    record = {
        "received_at": datetime.now(timezone.utc).isoformat(),
        "host": event.host,
        "source": event.source,
        "severity": event.severity,
        "payload": event.payload,
    }
    try:
        event_queue.put_nowait(record)
    except asyncio.QueueFull:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion queue is full; retry with backoff.",
        )
    return {"status": "queued", "queue_depth": event_queue.qsize()}