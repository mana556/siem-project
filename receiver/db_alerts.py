import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import aiosqlite


async def claim_alert_delivery(
    conn: aiosqlite.Connection,
    now: Optional[datetime] = None,
    lease_seconds: int = 30,
) -> Optional[Dict[str, Any]]:
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    current_text = current.isoformat()
    lease_until = (current + timedelta(seconds=lease_seconds)).isoformat()
    try:
        await conn.execute("BEGIN IMMEDIATE")
        async with conn.execute(
            """
            SELECT id, alert_id, payload, attempt_count
            FROM alert_outbox
            WHERE delivered_at IS NULL
              AND next_attempt_at <= ?
              AND (lease_until IS NULL OR lease_until <= ?)
            ORDER BY id
            LIMIT 1
            """,
            (current_text, current_text),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            await conn.commit()
            return None

        await conn.execute(
            """
            UPDATE alert_outbox
            SET attempt_count = attempt_count + 1, lease_until = ?
            WHERE id = ?
            """,
            (lease_until, row[0]),
        )
        await conn.commit()
    except aiosqlite.Error:
        await conn.rollback()
        raise

    return {
        "id": row[0],
        "alert_id": row[1],
        "payload": json.loads(row[2]),
        "attempt_count": row[3] + 1,
    }


async def complete_alert_delivery(
    conn: aiosqlite.Connection, delivery_id: int
) -> None:
    await conn.execute(
        """
        UPDATE alert_outbox
        SET delivered_at = ?, lease_until = NULL, last_error = NULL
        WHERE id = ? AND delivered_at IS NULL
        """,
        (datetime.now(timezone.utc).isoformat(), delivery_id),
    )
    await conn.commit()


async def retry_alert_delivery(
    conn: aiosqlite.Connection,
    delivery_id: int,
    error: str,
    retry_at: datetime,
) -> None:
    await conn.execute(
        """
        UPDATE alert_outbox
        SET next_attempt_at = ?, lease_until = NULL, last_error = ?
        WHERE id = ? AND delivered_at IS NULL
        """,
        (retry_at.astimezone(timezone.utc).isoformat(), error, delivery_id),
    )
    await conn.commit()


async def get_alert_delivery_stats(conn: aiosqlite.Connection) -> Dict[str, int]:
    async with conn.execute(
        """
        SELECT
            COALESCE(SUM(CASE WHEN delivered_at IS NULL THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN delivered_at IS NOT NULL THEN 1 ELSE 0 END), 0)
        FROM alert_outbox
        """
    ) as cursor:
        pending, delivered = await cursor.fetchone()
    return {"pending": pending, "delivered": delivered}


async def get_alerts(
    conn: aiosqlite.Connection, limit: int = 100, after_id: int = 0
) -> List[Dict[str, Any]]:
    async with conn.execute(
        """
        SELECT id, rule_id, title, severity, mitre_tactic, src_ip, detail,
               triggered_at, trigger_event_id
        FROM alerts
        WHERE id > ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (after_id, limit),
    ) as cursor:
        rows = await cursor.fetchall()
    return [
        {
            "id": row[0],
            "rule_id": row[1],
            "title": row[2],
            "severity": row[3],
            "mitre_tactic": row[4],
            "src_ip": row[5],
            "detail": row[6],
            "triggered_at": row[7],
            "trigger_event_id": row[8],
        }
        for row in rows
    ]
