import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

import aiosqlite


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
