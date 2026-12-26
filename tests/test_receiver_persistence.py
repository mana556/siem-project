import asyncio
import contextlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import aiosqlite
from fastapi import HTTPException

import receiver.app as receiver_app
from receiver.db import archive_expired_events, get_stats, init_db, insert_batch


class DurableIngestTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "events.db"
        self.conn = await init_db(str(self.db_path))
        self.queue = asyncio.Queue()

    async def asyncTearDown(self):
        await self.conn.close()
        self.temp_dir.cleanup()

    def make_event(self):
        return receiver_app.EventIn(
            payload={
                "agent_id": "persistence-test",
                "seq": 1,
                "ts_utc": "2026-12-23T00:00:00Z",
                "source": "app",
                "raw_msg": "persistence test event",
            }
        )

    async def test_ingest_waits_until_batch_is_committed(self):
        insert_started = asyncio.Event()
        allow_commit = asyncio.Event()

        async def delayed_insert(
            conn, batch, rules=(), webhook_enabled=False
        ):
            insert_started.set()
            await allow_commit.wait()
            return await insert_batch(
                conn, batch, rules, webhook_enabled=webhook_enabled
            )

        with patch.object(receiver_app, "event_queue", self.queue), patch.object(
            receiver_app, "insert_batch", delayed_insert
        ):
            writer = asyncio.create_task(receiver_app.db_writer(self.conn))
            try:
                request = asyncio.create_task(receiver_app.ingest(self.make_event()))
                await asyncio.wait_for(insert_started.wait(), timeout=1)
                self.assertFalse(request.done())

                allow_commit.set()
                response = await asyncio.wait_for(request, timeout=1)
                self.assertEqual(response["status"], "persisted")
                self.assertEqual((await get_stats(self.conn))["count"], 1)
            finally:
                await self.queue.join()
                writer.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await writer

    async def test_duplicate_agent_sequence_is_stored_once(self):
        record = {
            "received_at": "2026-12-23T00:00:00+00:00",
            "host": "persistence-test",
            "source": "app",
            "severity": "info",
            "payload": {
                "agent_id": "persistence-test",
                "seq": 7,
                "ts_utc": "2026-12-23T00:00:00Z",
                "source": "app",
                "raw_msg": "duplicate retry",
            },
        }

        await insert_batch(self.conn, [record])
        await insert_batch(self.conn, [record])

        self.assertEqual((await get_stats(self.conn))["count"], 1)
        async with self.conn.execute(
            "SELECT event_key FROM events"
        ) as cursor:
            row = await cursor.fetchone()
        self.assertEqual(row[0], "agent:persistence-test:7")

    async def test_database_failure_returns_retryable_service_unavailable(self):
        async def fail_insert(
            conn, batch, rules=(), webhook_enabled=False
        ):
            raise aiosqlite.OperationalError("database unavailable")

        with patch.object(receiver_app, "event_queue", self.queue), patch.object(
            receiver_app, "insert_batch", fail_insert
        ):
            writer = asyncio.create_task(receiver_app.db_writer(self.conn))
            try:
                with self.assertRaises(HTTPException) as raised:
                    await receiver_app.ingest(self.make_event())

                self.assertEqual(raised.exception.status_code, 503)
                self.assertEqual((await get_stats(self.conn))["count"], 0)
            finally:
                await self.queue.join()
                writer.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await writer

    async def test_failed_batch_rolls_back_earlier_rows(self):
        await self.conn.execute(
            """
            CREATE TRIGGER reject_event BEFORE INSERT ON events
            WHEN NEW.host = 'reject'
            BEGIN
                SELECT RAISE(ABORT, 'rejected test row');
            END;
            """
        )
        await self.conn.commit()
        batch = [
            {
                "received_at": "2026-12-23T00:00:00+00:00",
                "host": "accepted-first",
                "source": "app",
                "severity": "info",
                "payload": {"raw_msg": "first row"},
            },
            {
                "received_at": "2026-12-23T00:00:01+00:00",
                "host": "reject",
                "source": "app",
                "severity": "info",
                "payload": {"raw_msg": "rejected row"},
            },
        ]

        with self.assertRaises(aiosqlite.Error):
            await insert_batch(self.conn, batch)

        self.assertEqual((await get_stats(self.conn))["count"], 0)

    async def test_multiple_connections_write_to_shared_database(self):
        second_conn = await init_db(str(self.db_path))
        try:
            await asyncio.gather(
                insert_batch(self.conn, [self.make_record("worker-1")]),
                insert_batch(second_conn, [self.make_record("worker-2")]),
            )

            self.assertEqual((await get_stats(self.conn))["count"], 2)
        finally:
            await second_conn.close()

    async def test_expired_events_are_archived_before_live_rows_are_deleted(self):
        await insert_batch(
            self.conn,
            [
                self.make_record("old-1", "2025-01-01T00:00:00+00:00"),
                self.make_record("old-2", "2025-01-02T00:00:00+00:00"),
                self.make_record("current", "2025-04-02T00:00:00+00:00"),
            ],
        )
        archive_path = Path(self.temp_dir.name) / "archive" / "events.db"
        cutoff = datetime(2025, 4, 1, tzinfo=timezone.utc)

        archived = await archive_expired_events(
            str(self.db_path), str(archive_path), cutoff, batch_size=1
        )

        self.assertEqual(archived, 2)
        self.assertEqual((await get_stats(self.conn))["count"], 1)

        archive_conn = await aiosqlite.connect(str(archive_path))
        try:
            async with archive_conn.execute(
                "SELECT COUNT(*) FROM archived_events"
            ) as cursor:
                self.assertEqual((await cursor.fetchone())[0], 2)
        finally:
            await archive_conn.close()

        self.assertEqual(
            await archive_expired_events(
                str(self.db_path), str(archive_path), cutoff, batch_size=1
            ),
            0,
        )

    @staticmethod
    def make_record(host, received_at="2026-12-23T00:00:00+00:00"):
        return {
            "received_at": received_at,
            "host": host,
            "source": "app",
            "severity": "info",
            "payload": {"raw_msg": "database coordination test"},
        }


if __name__ == "__main__":
    unittest.main()
