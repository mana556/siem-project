import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlsplit

import aiosqlite
import httpx

from receiver.db import (
    claim_alert_delivery,
    complete_alert_delivery,
    init_db,
    retry_alert_delivery,
)

logger = logging.getLogger(__name__)

DELIVERY_TIMEOUT_SECONDS = 10
OUTBOX_POLL_INTERVAL_SECONDS = 0.5
OUTBOX_LEASE_SECONDS = 30
RETRY_BASE_SECONDS = 1
RETRY_MAX_SECONDS = 300


def validate_webhook_url(url: Optional[str]) -> Optional[str]:
    if url is None or not url.strip():
        return None

    parsed = urlsplit(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("SIEM_ALERT_WEBHOOK_URL must be an absolute HTTP(S) URL")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("SIEM_ALERT_WEBHOOK_URL has an invalid port") from exc
    if parsed.username or parsed.password:
        raise ValueError(
            "Do not put webhook credentials in the URL; use "
            "SIEM_ALERT_WEBHOOK_BEARER_TOKEN"
        )
    return url.strip()


def retry_delay_seconds(attempt_count: int) -> int:
    exponent = min(max(0, attempt_count - 1), 9)
    return min(RETRY_BASE_SECONDS * (2**exponent), RETRY_MAX_SECONDS)


async def deliver_next_alert(conn, client, url, bearer_token=None) -> bool:
    delivery = await claim_alert_delivery(
        conn, lease_seconds=OUTBOX_LEASE_SECONDS
    )
    if delivery is None:
        return False

    headers = {"Idempotency-Key": f"siem-alert-{delivery['alert_id']}"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"

    try:
        response = await client.post(url, json=delivery["payload"], headers=headers)
    except httpx.HTTPError as exc:
        error = type(exc).__name__
    else:
        if 200 <= response.status_code < 300:
            await complete_alert_delivery(conn, delivery["id"])
            logger.info(
                "Delivered alert id=%s to webhook on attempt %s",
                delivery["alert_id"],
                delivery["attempt_count"],
            )
            return True
        error = f"HTTP {response.status_code}"

    retry_at = datetime.now(timezone.utc) + timedelta(
        seconds=retry_delay_seconds(delivery["attempt_count"])
    )
    await retry_alert_delivery(
        conn,
        delivery["id"],
        error=error,
        retry_at=retry_at,
    )
    logger.warning(
        "Webhook delivery failed for alert id=%s on attempt %s (%s); retry scheduled",
        delivery["alert_id"],
        delivery["attempt_count"],
        error,
    )
    return True


async def alert_webhook_worker(db_path, url, bearer_token=None) -> None:
    conn = await init_db(db_path)
    try:
        async with httpx.AsyncClient(
            timeout=DELIVERY_TIMEOUT_SECONDS
        ) as client:
            while True:
                try:
                    attempted = await deliver_next_alert(
                        conn, client, url, bearer_token
                    )
                except aiosqlite.Error:
                    logger.exception("Alert webhook outbox database operation failed")
                    await asyncio.sleep(1)
                    continue
                if not attempted:
                    await asyncio.sleep(OUTBOX_POLL_INTERVAL_SECONDS)
    finally:
        await conn.close()
