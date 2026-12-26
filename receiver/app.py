import asyncio
import contextlib
import hmac
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import aiosqlite
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from fastapi.staticfiles import StaticFiles

from receiver.dashboard_auth import (
    DASHBOARD_SESSION_COOKIE,
    DASHBOARD_SESSION_MAX_AGE,
    DashboardLoginIn,
    _dashboard_config,
    _dashboard_session_value,
    _has_dashboard_session,
    require_dashboard_session,
)
from receiver.dashboard_routes import (
    DASHBOARD_POLL_INTERVAL_SEC,
    DASHBOARD_STATIC_DIR,
    dashboard_events,
    dashboard_home,
    dashboard_login,
    dashboard_login_page,
    dashboard_logout,
    dashboard_page,
    dashboard_summary,
    router as dashboard_router,
    _create_dashboard_stream,
    dashboard_event_stream as _dashboard_event_stream,
)
from receiver.db import (
    ARCHIVE_DB_PATH, DB_PATH, RETENTION_DAYS, archive_expired_events,
    get_alert_delivery_stats, get_alerts, get_stats, init_db, insert_batch,
)
from receiver.alert_webhook import alert_webhook_worker, validate_webhook_url
from receiver.detection import load_rules
from receiver.enrich import enrich_event
from shared.schema import REQUIRED_FIELDS, validate as validate_agent_event

MAX_QUEUE_SIZE = 10_000
BATCH_SIZE = 100
FLUSH_INTERVAL_SEC = 0.05
RETENTION_INTERVAL_SEC = 24 * 60 * 60

logger = logging.getLogger(__name__)
INGEST_TOKEN = os.environ.get("SIEM_INGEST_TOKEN")


class EventIn(BaseModel):
    host: Optional[str] = "unknown"
    source: Optional[str] = "agent"
    severity: Optional[str] = "info"
    payload: Dict[str, Any] = Field(default_factory=dict)


@dataclass
class PendingWrite:
    record: Dict[str, Any]
    committed: asyncio.Future[None]


event_queue: asyncio.Queue[PendingWrite] = asyncio.Queue(maxsize=MAX_QUEUE_SIZE)


async def db_writer(conn, rules=(), webhook_enabled=False) -> None:
    while True:
        batch: List[PendingWrite] = []
        try:
            batch.append(await asyncio.wait_for(
                event_queue.get(), timeout=FLUSH_INTERVAL_SEC
            ))

            while len(batch) < BATCH_SIZE and not event_queue.empty():
                batch.append(event_queue.get_nowait())
        except asyncio.TimeoutError:
            continue

        try:
            alerts = await insert_batch(
                conn,
                [item.record for item in batch],
                rules,
                webhook_enabled=webhook_enabled,
            )
        except aiosqlite.Error as exc:
            logger.exception("Failed to persist ingestion batch")
            for item in batch:
                if not item.committed.done():
                    item.committed.set_exception(exc)
        else:
            for item in batch:
                if not item.committed.done():
                    item.committed.set_result(None)
            for alert in alerts:
                logger.info(
                    "[ALERT] %s %s src_ip=%s %s",
                    alert["severity"].upper(),
                    alert["rule_id"],
                    alert["src_ip"],
                    alert["title"],
                )
        finally:
            for _ in batch:
                event_queue.task_done()


async def retention_worker() -> None:
    while True:
        cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
        try:
            archived = await archive_expired_events(
                DB_PATH, ARCHIVE_DB_PATH, cutoff
            )
        except (aiosqlite.Error, OSError):
            logger.exception("Retention archival failed; it will be retried")
        else:
            if archived:
                logger.info(
                    "Archived and removed %d events older than %d days",
                    archived,
                    RETENTION_DAYS,
                )
        await asyncio.sleep(RETENTION_INTERVAL_SEC)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    webhook_url = validate_webhook_url(os.getenv("SIEM_ALERT_WEBHOOK_URL"))
    webhook_token = os.getenv("SIEM_ALERT_WEBHOOK_BEARER_TOKEN")
    if webhook_token:
        webhook_token = webhook_token.strip() or None
    if webhook_token and not webhook_url:
        raise ValueError(
            "SIEM_ALERT_WEBHOOK_BEARER_TOKEN requires SIEM_ALERT_WEBHOOK_URL"
        )

    rules = load_rules()
    conn = await init_db()
    app.state.db = conn
    app.state.rules = rules
    app.state.alert_webhook_enabled = bool(webhook_url)
    writer_task = asyncio.create_task(
        db_writer(conn, rules, webhook_enabled=bool(webhook_url))
    )
    webhook_task = (
        asyncio.create_task(
            alert_webhook_worker(DB_PATH, webhook_url, webhook_token)
        )
        if webhook_url
        else None
    )
    retention_task = asyncio.create_task(retention_worker())
    try:
        yield
    finally:
        await event_queue.join()
        if webhook_task:
            webhook_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await webhook_task
        retention_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await retention_task
        writer_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await writer_task
        await conn.close()


app = FastAPI(title="SIEM Async Queue Receiver", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=DASHBOARD_STATIC_DIR), name="static")
app.include_router(dashboard_router)


def dashboard_event_stream(request: Request, after_id: int):
    return _dashboard_event_stream(app.state.db, request, after_id)


async def dashboard_stream(
    request: Request,
    after_id: int = 0,
    last_event_id: Optional[str] = None,
):
    return await _create_dashboard_stream(
        app.state.db, request, after_id, last_event_id
    )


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
    delivery_stats = await get_alert_delivery_stats(app.state.db)
    return {
        "status": "ok",
        "queue_depth": event_queue.qsize(),
        "db": stats,
        "alert_delivery": {
            "enabled": getattr(app.state, "alert_webhook_enabled", False),
            **delivery_stats,
        },
    }


@app.get("/alerts")
async def list_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    after_id: int = Query(default=0, ge=0),
):
    return {
        "alerts": await get_alerts(app.state.db, limit=limit, after_id=after_id)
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
            validated = validate_agent_event(payload).to_dict()
            extras = {
                key: value
                for key, value in payload.items()
                if key not in REQUIRED_FIELDS
            }
            payload = {**validated, **extras}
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
    
    committed = asyncio.get_running_loop().create_future()
    pending = PendingWrite(record=record, committed=committed)
    try:
        event_queue.put_nowait(pending)
    except asyncio.QueueFull:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion queue is full; retry with backoff.",
        )

    try:
        await committed
    except aiosqlite.Error as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Event could not be persisted; retry with backoff.",
        ) from exc

    print(f"[INGEST] agent_id={enriched_payload.get('agent_id')} seq={enriched_payload.get('seq')} source={enriched_payload.get('source')} src_ip={enriched_payload.get('src_ip')} country={enriched_payload.get('geo_country')} | msg={enriched_payload.get('raw_msg')}", flush=True)
    return {"status": "persisted", "queue_depth": event_queue.qsize()}