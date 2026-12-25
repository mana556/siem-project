import asyncio
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

import receiver.app as receiver_app
from receiver.db import (
    get_dashboard_events,
    get_dashboard_summary,
    init_db,
    insert_batch,
)


class DashboardAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.temp_dir = tempfile.TemporaryDirectory()
        db_path = Path(cls.temp_dir.name) / "dashboard.db"

        async def init_test_db():
            return await init_db(str(db_path))

        cls.init_db_patcher = patch.object(
            receiver_app, "init_db", side_effect=init_test_db
        )
        cls.db_path_patcher = patch.object(receiver_app, "DB_PATH", str(db_path))
        cls.archive_path_patcher = patch.object(
            receiver_app,
            "ARCHIVE_DB_PATH",
            Path(cls.temp_dir.name) / "archive.db",
        )
        cls.env_patcher = patch.dict(
            "os.environ",
            {
                "SIEM_DASHBOARD_USERNAME": "analyst",
                "SIEM_DASHBOARD_PASSWORD": "test-password",
                "SIEM_DASHBOARD_SESSION_SECRET": "test-session-secret",
                "SIEM_ALERT_WEBHOOK_URL": "",
            },
        )
        cls.init_db_patcher.start()
        cls.db_path_patcher.start()
        cls.archive_path_patcher.start()
        cls.env_patcher.start()
        cls.client = TestClient(receiver_app.app)
        receiver_app.event_queue = asyncio.Queue(
            maxsize=receiver_app.MAX_QUEUE_SIZE
        )
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        receiver_app.event_queue = asyncio.Queue(
            maxsize=receiver_app.MAX_QUEUE_SIZE
        )
        cls.env_patcher.stop()
        cls.archive_path_patcher.stop()
        cls.db_path_patcher.stop()
        cls.init_db_patcher.stop()
        cls.temp_dir.cleanup()
        super().tearDownClass()

    def setUp(self):
        self.client.cookies.clear()

    def test_dashboard_and_data_require_login(self):
        page = self.client.get("/dashboard", follow_redirects=False)
        events = self.client.get("/api/events")
        stream = self.client.get("/api/stream")

        self.assertEqual(page.status_code, 303)
        self.assertEqual(page.headers["location"], "/login")
        self.assertEqual(events.status_code, 401)
        self.assertEqual(stream.status_code, 401)

    def test_login_sets_http_only_cookie_and_rejects_bad_credentials(self):
        invalid = self.client.post(
            "/api/login",
            json={"username": "analyst", "password": "wrong"},
        )
        valid = self.client.post(
            "/api/login",
            json={"username": "analyst", "password": "test-password"},
        )
        dashboard = self.client.get("/dashboard")
        events = self.client.get("/api/events")
        summary = self.client.get("/api/summary")
        script = self.client.get("/static/dashboard.js")

        self.assertEqual(invalid.status_code, 401)
        self.assertEqual(valid.status_code, 200)
        self.assertIn("httponly", valid.headers["set-cookie"].lower())
        self.assertIn("samesite=strict", valid.headers["set-cookie"].lower())
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn("Security overview", dashboard.text)
        self.assertEqual(events.status_code, 200)
        self.assertEqual(summary.status_code, 200)
        self.assertIn("event_count", summary.json())
        self.assertEqual(script.status_code, 200)
        self.assertIn("update('none')", script.text)

    def test_tampered_session_cookie_is_rejected(self):
        self.client.post(
            "/api/login",
            json={"username": "analyst", "password": "test-password"},
        )
        token = self.client.cookies[receiver_app.DASHBOARD_SESSION_COOKIE]
        self.client.cookies.set(
            receiver_app.DASHBOARD_SESSION_COOKIE, token[:-1] + "A"
        )

        response = self.client.get("/api/events")

        self.assertEqual(response.status_code, 401)


class DashboardReplayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.conn = await init_db(str(Path(self.temp_dir.name) / "events.db"))
        self.previous_db = getattr(receiver_app.app.state, "db", None)
        receiver_app.app.state.db = self.conn
        records = [self.make_record(seq) for seq in range(1, 4)]
        rules = [
            {
                "id": "RULE-DASHBOARD",
                "title": "Dashboard test alert",
                "severity": "high",
                "mitre_tactic": "TA0006",
                "condition": {
                    "event_type": "auth_failure",
                    "service": "ssh",
                    "threshold": 1,
                },
            }
        ]
        self.rules = rules
        await insert_batch(self.conn, records, rules)

    async def asyncTearDown(self):
        await self.conn.close()
        if self.previous_db is None:
            del receiver_app.app.state.db
        else:
            receiver_app.app.state.db = self.previous_db
        self.temp_dir.cleanup()

    async def test_after_id_replays_events_with_their_alerts(self):
        replayed = await get_dashboard_events(self.conn, after_id=1, limit=100)

        self.assertEqual([event["id"] for event in replayed], [2, 3])
        self.assertEqual(
            [event["alerts"][0]["rule_id"] for event in replayed],
            ["RULE-DASHBOARD", "RULE-DASHBOARD"],
        )
        self.assertEqual(replayed[0]["payload"]["seq"], 2)

    async def test_summary_counts_recent_events_alerts_and_sources(self):
        summary = await get_dashboard_summary(self.conn)

        self.assertEqual(summary["event_count"], 3)
        self.assertEqual(summary["alert_count"], 3)
        self.assertEqual(summary["high_alert_count"], 3)
        self.assertEqual(summary["host_count"], 1)
        self.assertEqual(summary["sources"], [{"source": "auth.log", "count": 3}])
        self.assertEqual(sum(point["count"] for point in summary["timeline"]), 3)
        self.assertEqual(summary["alert_rules"][0]["rule_id"], "RULE-DASHBOARD")
        self.assertEqual(summary["geo_points"], [])

    async def test_summary_maps_geoip_for_alert_triggering_sources(self):
        record = self.make_record(4)
        record["payload"].update(
            geo_country="United States",
            geo_lat=37.751,
            geo_lon=-97.822,
        )
        await insert_batch(self.conn, [record], self.rules)

        summary = await get_dashboard_summary(self.conn)

        self.assertEqual(
            summary["geo_points"],
            [
                {
                    "src_ip": "192.0.2.4",
                    "country": "United States",
                    "city": None,
                    "latitude": 37.751,
                    "longitude": -97.822,
                    "count": 1,
                }
            ],
        )

    async def test_sse_stream_emits_replay_cursor_and_alerts(self):
        class ConnectedRequest:
            async def is_disconnected(self):
                return False

        stream = receiver_app.dashboard_event_stream(ConnectedRequest(), 1)
        try:
            first = await asyncio.wait_for(stream.__anext__(), timeout=1)
        finally:
            await stream.aclose()

        self.assertTrue(first.startswith("id: 2\n"))
        self.assertIn("event: event\n", first)
        self.assertIn('"rule_id":"RULE-DASHBOARD"', first)

    async def test_last_event_id_resumes_after_browser_reconnect(self):
        class ConnectedRequest:
            async def is_disconnected(self):
                return False

        response = await receiver_app.dashboard_stream(
            ConnectedRequest(), after_id=0, last_event_id="2"
        )
        try:
            first = await asyncio.wait_for(
                response.body_iterator.__anext__(), timeout=1
            )
        finally:
            await response.body_iterator.aclose()

        self.assertTrue(first.startswith("id: 3\n"))

    async def test_invalid_last_event_id_is_rejected(self):
        class ConnectedRequest:
            async def is_disconnected(self):
                return False

        with self.assertRaises(HTTPException) as raised:
            await receiver_app.dashboard_stream(
                ConnectedRequest(), after_id=0, last_event_id="not-an-id"
            )

        self.assertEqual(raised.exception.status_code, 400)

    async def test_independent_streams_both_receive_new_events(self):
        await insert_batch(self.conn, [self.make_record(4)])

        class ConnectedRequest:
            async def is_disconnected(self):
                return False

        first_tab = receiver_app.dashboard_event_stream(ConnectedRequest(), 3)
        second_tab = receiver_app.dashboard_event_stream(ConnectedRequest(), 3)
        try:
            first, second = await asyncio.gather(
                asyncio.wait_for(first_tab.__anext__(), timeout=1),
                asyncio.wait_for(second_tab.__anext__(), timeout=1),
            )
        finally:
            await asyncio.gather(first_tab.aclose(), second_tab.aclose())

        self.assertTrue(first.startswith("id: 4\n"))
        self.assertTrue(second.startswith("id: 4\n"))

    @staticmethod
    def make_record(seq):
        received_at = datetime.now(timezone.utc).isoformat()
        return {
            "received_at": received_at,
            "host": "dashboard-test",
            "source": "auth.log",
            "severity": "info",
            "payload": {
                "seq": seq,
                "raw_msg": "Failed password from 192.0.2.55",
                "event_type": "auth_failure",
                "service": "ssh",
                "source_ip": f"192.0.2.{seq}",
                "src_ip": f"192.0.2.{seq}",
            },
        }


if __name__ == "__main__":
    unittest.main()
