import json
import os
from typing import Any, Dict, List

import aiosqlite

DB_PATH = os.getenv("SIEM_DB_PATH", "receiver/siem_events.db")

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    host TEXT,
    source TEXT,
    severity TEXT,
    payload TEXT NOT NULL
);
"""


async def init_db(db_path: str = DB_PATH) -> aiosqlite.Connection:
    conn = await aiosqlite.connect(db_path)
    await conn.execute("PRAGMA journal_mode=WAL;")
    await conn.execute("PRAGMA synchronous=NORMAL;")
    await conn.execute("PRAGMA busy_timeout=5000;")
    await conn.execute(CREATE_TABLE_SQL)
    await conn.commit()
    return conn


async def insert_batch(
    conn: aiosqlite.Connection, batch: List[Dict[str, Any]]
) -> int:
    rows = [
        (
            item["received_at"],
            item.get("host"),
            item.get("source"),
            item.get("severity"),
            json.dumps(item["payload"]),
        )
        for item in batch
    ]
    await conn.executemany(
        """
        INSERT INTO events (received_at, host, source, severity, payload)
        VALUES (?, ?, ?, ?, ?)
        """,
        rows,
    )
    await conn.commit()
    return len(rows)


async def get_stats(conn: aiosqlite.Connection) -> Dict[str, Any]:
    async with conn.execute(
        "SELECT COUNT(*), MIN(id), MAX(id) FROM events"
    ) as cursor:
        count, min_id, max_id = await cursor.fetchone()
    return {"count": count, "min_id": min_id, "max_id": max_id}