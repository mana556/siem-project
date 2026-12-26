import json
import math
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import aiosqlite

from receiver.detection import event_matches_rule, max_rule_window, normalize_event

DB_PATH = os.getenv("SIEM_DB_PATH", "receiver/siem_events.db")
ARCHIVE_DB_PATH = Path(
    os.getenv(
        "SIEM_ARCHIVE_DB_PATH",
        str(Path(__file__).resolve().parent / "archive" / "events_archive.db"),
    )
)
RETENTION_DAYS = 90
ARCHIVE_BATCH_SIZE = 500
ALERT_DEDUP_WINDOW_SECONDS = 60

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    host TEXT,
    source TEXT,
    severity TEXT,
    payload TEXT NOT NULL,
    event_key TEXT UNIQUE
);
"""

CREATE_RETENTION_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_events_received_at_id
ON events (received_at, id);
"""

CREATE_ARCHIVE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS archived_events (
    original_id INTEGER PRIMARY KEY,
    received_at TEXT NOT NULL,
    host TEXT,
    source TEXT,
    severity TEXT,
    payload TEXT NOT NULL,
    event_key TEXT UNIQUE
);
"""

CREATE_ALERTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    mitre_tactic TEXT,
    src_ip TEXT NOT NULL,
    detail TEXT NOT NULL,
    triggered_at TEXT NOT NULL,
    trigger_event_id INTEGER NOT NULL
);
"""

CREATE_ALERT_DEDUP_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS alert_dedup (
    rule_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    last_alerted_at TEXT NOT NULL,
    PRIMARY KEY (rule_id, src_ip)
);
"""

CREATE_RULE_OBSERVATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS rule_observations (
    rule_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    observed_at TEXT NOT NULL,
    dst_port INTEGER,
    PRIMARY KEY (rule_id, event_id)
);
"""

CREATE_RULE_OBSERVATIONS_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_rule_observations_window
ON rule_observations (rule_id, src_ip, observed_at);
"""

CREATE_ALERTS_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_alerts_triggered_at
ON alerts (triggered_at, id);
"""

CREATE_ALERT_OUTBOX_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS alert_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    lease_until TEXT,
    delivered_at TEXT,
    last_error TEXT
);
"""

CREATE_ALERT_OUTBOX_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_alert_outbox_pending
ON alert_outbox (delivered_at, next_attempt_at, lease_until, id);
"""


def _event_key(payload: Dict[str, Any]) -> Optional[str]:
    if not isinstance(payload, dict):
        return None
    agent_id = payload.get("agent_id")
    seq = payload.get("seq")
    if isinstance(agent_id, str) and agent_id and isinstance(seq, int) and not isinstance(seq, bool) and seq >= 0:
        return f"agent:{agent_id}:{seq}"
    event_id = payload.get("event_id")
    if isinstance(event_id, str) and event_id:
        return f"event:{event_id}"
    return None


async def _ensure_event_key_column(conn: aiosqlite.Connection, table: str) -> None:
    async with conn.execute(f"PRAGMA table_info({table})") as cursor:
        columns = await cursor.fetchall()
    if "event_key" not in {column[1] for column in columns}:
        await conn.execute(f"ALTER TABLE {table} ADD COLUMN event_key TEXT")


async def _backfill_event_keys(conn: aiosqlite.Connection, table: str) -> None:
    id_column = "original_id" if table == "archived_events" else "id"
    async with conn.execute(
        f"SELECT {id_column}, payload FROM {table} WHERE event_key IS NULL"
    ) as cursor:
        rows = await cursor.fetchall()

    updates = []
    seen_keys: Dict[str, int] = {}
    duplicate_ids = []
    for row_id, payload_text in rows:
        try:
            payload = json.loads(payload_text)
        except (json.JSONDecodeError, TypeError):
            continue
        event_key = _event_key(payload)
        if event_key:
            if event_key in seen_keys:
                duplicate_ids.append(row_id)
            else:
                seen_keys[event_key] = row_id
                updates.append((event_key, row_id))
    if duplicate_ids:
        placeholders = ",".join("?" for _ in duplicate_ids)
        await conn.execute(
            f"DELETE FROM {table} WHERE {id_column} IN ({placeholders})",
            duplicate_ids,
        )
    if updates:
        await conn.executemany(
            f"UPDATE {table} SET event_key = ? WHERE {id_column} = ?",
            updates,
        )

    if table == "events":
        await conn.execute(
            """
            DELETE FROM events
            WHERE event_key IS NOT NULL
              AND id NOT IN (
                  SELECT MIN(id) FROM events
                  WHERE event_key IS NOT NULL
                  GROUP BY event_key
              )
            """
        )
    elif table == "archived_events":
        await conn.execute(
            """
            DELETE FROM archived_events
            WHERE event_key IS NOT NULL
              AND original_id NOT IN (
                  SELECT MIN(original_id) FROM archived_events
                  WHERE event_key IS NOT NULL
                  GROUP BY event_key
              )
            """
        )
    await conn.commit()


async def _create_event_key_index(
    conn: aiosqlite.Connection, table: str
) -> None:
    await conn.execute(
        f"CREATE UNIQUE INDEX IF NOT EXISTS idx_{table}_event_key "
        f"ON {table}(event_key)"
    )
    await conn.commit()


async def init_db(db_path: str = DB_PATH) -> aiosqlite.Connection:
    conn = await aiosqlite.connect(db_path)
    await conn.execute("PRAGMA busy_timeout=5000;")
    await conn.execute("PRAGMA journal_mode=WAL;")
    await conn.execute("PRAGMA synchronous=FULL;")
    await conn.execute(CREATE_TABLE_SQL)
    await _ensure_event_key_column(conn, "events")
    await _backfill_event_keys(conn, "events")
    await _create_event_key_index(conn, "events")
    await conn.execute(CREATE_RETENTION_INDEX_SQL)
    await conn.execute(CREATE_ALERTS_TABLE_SQL)
    await conn.execute(CREATE_ALERT_DEDUP_TABLE_SQL)
    await conn.execute(CREATE_RULE_OBSERVATIONS_TABLE_SQL)
    await conn.execute(CREATE_RULE_OBSERVATIONS_INDEX_SQL)
    await conn.execute(CREATE_ALERTS_INDEX_SQL)
    await conn.execute(CREATE_ALERT_OUTBOX_TABLE_SQL)
    await conn.execute(CREATE_ALERT_OUTBOX_INDEX_SQL)
    await conn.commit()
    return conn


async def insert_batch(
    conn: aiosqlite.Connection,
    batch: List[Dict[str, Any]],
    rules: Sequence[Dict[str, Any]] = (),
    webhook_enabled: bool = False,
) -> List[Dict[str, Any]]:
    alerts = []
    observation_window = max_rule_window(rules)
    try:
        for item in batch:
            event_key = _event_key(item["payload"])
            cursor = await conn.execute(
                """
                INSERT OR IGNORE INTO events
                    (received_at, host, source, severity, payload, event_key)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    item["received_at"],
                    item.get("host"),
                    item.get("source"),
                    item.get("severity"),
                    json.dumps(item["payload"]),
                    event_key,
                ),
            )
            if event_key and cursor.rowcount == 0:
                continue
            if rules:
                alerts.extend(
                    await _evaluate_event(
                        conn,
                        cursor.lastrowid,
                        item["received_at"],
                        item.get("source"),
                        item["payload"],
                        rules,
                        webhook_enabled,
                    )
                )

        if observation_window and batch:
            latest = max(
                datetime.fromisoformat(item["received_at"]) for item in batch
            )
            cutoff = (
                latest - timedelta(seconds=observation_window)
            ).astimezone(timezone.utc).isoformat()
            await conn.execute(
                "DELETE FROM rule_observations WHERE observed_at < ?", (cutoff,)
            )
        await conn.commit()
    except aiosqlite.Error:
        await conn.rollback()
        raise
    return alerts


async def _evaluate_event(
    conn: aiosqlite.Connection,
    event_id: int,
    received_at: str,
    source: str,
    payload: Dict[str, Any],
    rules: Sequence[Dict[str, Any]],
    webhook_enabled: bool,
) -> List[Dict[str, Any]]:
    event = normalize_event(payload, source)
    if not event:
        return []

    observed_at = datetime.fromisoformat(received_at).astimezone(timezone.utc)
    observed_text = observed_at.isoformat()
    generated = []
    for rule in rules:
        condition = rule["condition"]
        if not event_matches_rule(event, condition):
            continue

        source_ip = event.get("source_ip")
        if not isinstance(source_ip, str) or not source_ip:
            source_ip = None
        group_by = rule.get("group_by", ["source_ip"])
        if isinstance(group_by, str):
            group_by = [group_by]
        group_field = None
        group_value = None
        for field in group_by:
            value = source_ip if field == "source_ip" else event.get(field)
            if isinstance(value, str) and value:
                group_field = field
                group_value = value
                break
        if group_field is None or group_value is None:
            continue
        group_key = (
            group_value
            if group_field == "source_ip"
            else f"{group_field}:{group_value}"
        )

        dst_port = event.get("dst_port")
        if dst_port is not None:
            try:
                dst_port = int(dst_port)
            except (TypeError, ValueError):
                dst_port = None

        await conn.execute(
            """
            INSERT OR IGNORE INTO rule_observations
                (rule_id, src_ip, event_id, observed_at, dst_port)
            VALUES (?, ?, ?, ?, ?)
            """,
            (rule["id"], group_key, event_id, observed_text, dst_port),
        )

        window = condition.get("window_seconds", 60)
        cutoff = (observed_at - timedelta(seconds=window)).isoformat()
        if "distinct_ports_threshold" in condition:
            async with conn.execute(
                """
                SELECT COUNT(*), COUNT(DISTINCT dst_port)
                FROM rule_observations
                WHERE rule_id = ? AND src_ip = ? AND observed_at >= ?
                """,
                (rule["id"], group_key, cutoff),
            ) as cursor:
                count, distinct_ports = await cursor.fetchone()
            threshold_met = (
                distinct_ports >= condition["distinct_ports_threshold"]
            )
            detail = (
                f"matched {count} events across {distinct_ports} distinct ports"
            )
        else:
            async with conn.execute(
                """
                SELECT COUNT(*)
                FROM rule_observations
                WHERE rule_id = ? AND src_ip = ? AND observed_at >= ?
                """,
                (rule["id"], group_key, cutoff),
            ) as cursor:
                count = (await cursor.fetchone())[0]
            threshold_met = count >= condition.get("threshold", 1)
            detail = f"matched {count} events"

        if not threshold_met:
            continue

        async with conn.execute(
            """
            SELECT last_alerted_at FROM alert_dedup
            WHERE rule_id = ? AND src_ip = ?
            """,
            (rule["id"], group_key),
        ) as cursor:
            last_alerted = await cursor.fetchone()
        if last_alerted:
            elapsed = (
                observed_at - datetime.fromisoformat(last_alerted[0])
            ).total_seconds()
            if 0 <= elapsed < ALERT_DEDUP_WINDOW_SECONDS:
                continue

        alert = {
            "rule_id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "mitre_tactic": rule.get("mitre_tactic"),
            "src_ip": source_ip or "unknown",
            "detail": (
                f"{detail} (grouped by {group_field}={group_value})"
                if group_field != "source_ip"
                else detail
            ),
            "triggered_at": observed_text,
            "trigger_event_id": event_id,
        }
        alert_cursor = await conn.execute(
            """
            INSERT INTO alerts
                (rule_id, title, severity, mitre_tactic, src_ip, detail,
                 triggered_at, trigger_event_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert["rule_id"],
                alert["title"],
                alert["severity"],
                alert["mitre_tactic"],
                alert["src_ip"],
                alert["detail"],
                alert["triggered_at"],
                alert["trigger_event_id"],
            ),
        )
        alert["id"] = alert_cursor.lastrowid
        await conn.execute(
            """
            INSERT INTO alert_dedup(rule_id, src_ip, last_alerted_at)
            VALUES (?, ?, ?)
            ON CONFLICT(rule_id, src_ip)
            DO UPDATE SET last_alerted_at = excluded.last_alerted_at
            """,
            (rule["id"], group_key, observed_text),
        )
        if webhook_enabled:
            now_text = datetime.now(timezone.utc).isoformat()
            await conn.execute(
                """
                INSERT INTO alert_outbox
                    (alert_id, payload, created_at, next_attempt_at)
                VALUES (?, ?, ?, ?)
                """,
                (alert["id"], json.dumps(alert), now_text, now_text),
            )
        generated.append(alert)

    return generated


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


async def get_dashboard_events(
    conn: aiosqlite.Connection, after_id: int = 0, limit: int = 100
) -> List[Dict[str, Any]]:
    async with conn.execute(
        """
        SELECT id, received_at, host, source, severity, payload
        FROM events
        WHERE id > ?
        ORDER BY id
        LIMIT ?
        """,
        (after_id, limit),
    ) as cursor:
        rows = await cursor.fetchall()
    return await _dashboard_events_with_alerts(conn, rows)


async def get_recent_dashboard_events(
    conn: aiosqlite.Connection, limit: int = 100
) -> List[Dict[str, Any]]:
    async with conn.execute(
        """
        SELECT id, received_at, host, source, severity, payload
        FROM events
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ) as cursor:
        rows = list(reversed(await cursor.fetchall()))
    return await _dashboard_events_with_alerts(conn, rows)


async def get_dashboard_summary(
    conn: aiosqlite.Connection, now: Optional[datetime] = None
) -> Dict[str, Any]:
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cutoff = current - timedelta(hours=24)
    cutoff_text = cutoff.isoformat()

    async with conn.execute(
        """
        SELECT COUNT(*), COUNT(DISTINCT host)
        FROM events
        WHERE received_at >= ?
        """,
        (cutoff_text,),
    ) as cursor:
        event_count, host_count = await cursor.fetchone()

    async with conn.execute(
        """
        SELECT COUNT(*),
               COALESCE(SUM(CASE WHEN lower(severity) IN ('critical', 'high')
                                 THEN 1 ELSE 0 END), 0)
        FROM alerts
        WHERE triggered_at >= ?
        """,
        (cutoff_text,),
    ) as cursor:
        alert_count, high_alert_count = await cursor.fetchone()

    async with conn.execute(
        """
        SELECT COALESCE(source, 'unknown'), COUNT(*)
        FROM events
        WHERE received_at >= ?
        GROUP BY COALESCE(source, 'unknown')
        ORDER BY COUNT(*) DESC, 1
        LIMIT 8
        """,
        (cutoff_text,),
    ) as cursor:
        sources = [
            {"source": row[0], "count": row[1]}
            for row in await cursor.fetchall()
        ]

    start_bucket = cutoff.replace(minute=0, second=0, microsecond=0)
    end_bucket = current.replace(minute=0, second=0, microsecond=0)
    buckets = []
    bucket = start_bucket
    while bucket <= end_bucket:
        buckets.append(bucket)
        bucket += timedelta(hours=1)
    bucket_counts = {
        value.strftime("%Y-%m-%dT%H:00:00Z"): 0 for value in buckets
    }

    async with conn.execute(
        """
        SELECT strftime('%Y-%m-%dT%H:00:00Z', received_at), COUNT(*)
        FROM events
        WHERE received_at >= ?
        GROUP BY 1
        """,
        (cutoff_text,),
    ) as cursor:
        for label, count in await cursor.fetchall():
            if label in bucket_counts:
                bucket_counts[label] = count

    async with conn.execute(
        """
        SELECT rule_id, title, severity, COUNT(*), MAX(triggered_at)
        FROM alerts
        WHERE triggered_at >= ?
        GROUP BY rule_id, title, severity
        ORDER BY COUNT(*) DESC, MAX(triggered_at) DESC
        LIMIT 10
        """,
        (cutoff_text,),
    ) as cursor:
        alert_rules = [
            {
                "rule_id": row[0],
                "title": row[1],
                "severity": row[2],
                "count": row[3],
                "last_seen": row[4],
            }
            for row in await cursor.fetchall()
        ]

    async with conn.execute(
        """
        SELECT DISTINCT e.id, e.payload
        FROM events AS e
        JOIN alerts AS a ON a.trigger_event_id = e.id
        WHERE e.received_at >= ?
        ORDER BY e.id DESC
        LIMIT 5000
        """,
        (cutoff_text,),
    ) as cursor:
        geo_rows = await cursor.fetchall()

    geo_by_ip: Dict[str, Dict[str, Any]] = {}
    for event_id, payload_text in geo_rows:
        payload = json.loads(payload_text)
        latitude = payload.get("geo_lat")
        longitude = payload.get("geo_lon")
        if (
            isinstance(latitude, bool)
            or not isinstance(latitude, (int, float))
            or not math.isfinite(latitude)
            or not -90 <= latitude <= 90
            or isinstance(longitude, bool)
            or not isinstance(longitude, (int, float))
            or not math.isfinite(longitude)
            or not -180 <= longitude <= 180
        ):
            continue

        source_ip = payload.get("src_ip")
        key = source_ip if isinstance(source_ip, str) and source_ip else str(event_id)
        if key in geo_by_ip:
            geo_by_ip[key]["count"] += 1
        elif len(geo_by_ip) < 200:
            geo_by_ip[key] = {
                "src_ip": source_ip if isinstance(source_ip, str) else None,
                "country": payload.get("geo_country") or "unknown",
                "city": payload.get("geo_city"),
                "latitude": latitude,
                "longitude": longitude,
                "count": 1,
            }

    return {
        "window_start": cutoff_text,
        "window_end": current.isoformat(),
        "event_count": event_count,
        "alert_count": alert_count,
        "high_alert_count": high_alert_count,
        "host_count": host_count,
        "timeline": [
            {"bucket": label, "count": count}
            for label, count in bucket_counts.items()
        ],
        "sources": sources,
        "alert_rules": alert_rules,
        "geo_points": list(geo_by_ip.values()),
    }


async def _dashboard_events_with_alerts(
    conn: aiosqlite.Connection, rows: Sequence[Sequence[Any]]
) -> List[Dict[str, Any]]:
    if not rows:
        return []

    event_ids = [row[0] for row in rows]
    placeholders = ",".join("?" for _ in event_ids)
    async with conn.execute(
        f"""
        SELECT id, rule_id, title, severity, mitre_tactic, src_ip, detail,
               triggered_at, trigger_event_id
        FROM alerts
        WHERE trigger_event_id IN ({placeholders})
        ORDER BY id
        """,
        event_ids,
    ) as cursor:
        alert_rows = await cursor.fetchall()

    alerts_by_event: Dict[int, List[Dict[str, Any]]] = {}
    for alert in alert_rows:
        alerts_by_event.setdefault(alert[8], []).append(
            {
                "id": alert[0],
                "rule_id": alert[1],
                "title": alert[2],
                "severity": alert[3],
                "mitre_tactic": alert[4],
                "src_ip": alert[5],
                "detail": alert[6],
                "triggered_at": alert[7],
                "trigger_event_id": alert[8],
            }
        )

    return [
        {
            "id": row[0],
            "received_at": row[1],
            "host": row[2],
            "source": row[3],
            "severity": row[4],
            "payload": json.loads(row[5]),
            "alerts": alerts_by_event.get(row[0], []),
        }
        for row in rows
    ]


async def archive_expired_events(
    db_path: str,
    archive_path: str,
    cutoff: datetime,
    batch_size: int = ARCHIVE_BATCH_SIZE,
) -> int:
    if cutoff.tzinfo is None or cutoff.utcoffset() is None:
        raise ValueError("cutoff must be timezone-aware")
    if batch_size < 1:
        raise ValueError("batch_size must be positive")

    cutoff_text = cutoff.astimezone(timezone.utc).isoformat()
    Path(archive_path).parent.mkdir(parents=True, exist_ok=True)
    live_conn = await aiosqlite.connect(db_path)
    try:
        archive_conn = await aiosqlite.connect(archive_path)
        try:
            for conn in (live_conn, archive_conn):
                await conn.execute("PRAGMA busy_timeout=5000;")
                await conn.execute("PRAGMA synchronous=FULL;")
            await _ensure_event_key_column(live_conn, "events")
            await _backfill_event_keys(live_conn, "events")
            await _create_event_key_index(live_conn, "events")
            await archive_conn.execute(CREATE_ARCHIVE_TABLE_SQL)
            await _ensure_event_key_column(archive_conn, "archived_events")
            await _backfill_event_keys(archive_conn, "archived_events")
            await _create_event_key_index(archive_conn, "archived_events")
            await archive_conn.commit()

            archived = 0
            while True:
                await live_conn.execute("BEGIN IMMEDIATE;")
                async with live_conn.execute(
                    """
                    SELECT id, received_at, host, source, severity, payload, event_key
                    FROM events
                    WHERE received_at < ?
                    ORDER BY received_at, id
                    LIMIT ?
                    """,
                    (cutoff_text, batch_size),
                ) as cursor:
                    rows = await cursor.fetchall()

                if not rows:
                    await live_conn.rollback()
                    break

                try:
                    await archive_conn.executemany(
                        """
                        INSERT OR IGNORE INTO archived_events
                            (original_id, received_at, host, source, severity, payload, event_key)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
                    await archive_conn.commit()
                    await live_conn.executemany(
                        "DELETE FROM events WHERE id = ?",
                        [(row[0],) for row in rows],
                    )
                    await live_conn.commit()
                except aiosqlite.Error:
                    await live_conn.rollback()
                    await archive_conn.rollback()
                    raise

                archived += len(rows)

            return archived
        finally:
            await archive_conn.close()
    finally:
        await live_conn.close()


async def get_stats(conn: aiosqlite.Connection) -> Dict[str, Any]:
    async with conn.execute(
        "SELECT COUNT(*), MIN(id), MAX(id) FROM events"
    ) as cursor:
        count, min_id, max_id = await cursor.fetchone()
    return {"count": count, "min_id": min_id, "max_id": max_id}