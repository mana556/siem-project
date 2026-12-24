import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from receiver.alert_webhook import deliver_next_alert, validate_webhook_url
from receiver.db import (
    claim_alert_delivery,
    get_alert_delivery_stats,
    init_db,
    insert_batch,
)


class AlertWebhookTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "events.db")
        self.conn = await init_db(self.db_path)
        self.rules = [
            {
                "id": "RULE-WEBHOOK",
                "title": "Webhook test",
                "severity": "high",
                "mitre_tactic": "TA0006",
                "condition": {
                    "event_type": "auth_failure",
                    "service": "ssh",
                    "threshold": 1,
                },
            }
        ]
        await insert_batch(
            self.conn,
            [self.make_record()],
            self.rules,
            webhook_enabled=True,
        )

    async def asyncTearDown(self):
        await self.conn.close()
        self.temp_dir.cleanup()

    async def test_delivery_survives_reopen_and_uses_stable_idempotency_key(self):
        await self.conn.close()
        self.conn = await init_db(self.db_path)
        captured = []

        def respond(request):
            captured.append(request)
            return httpx.Response(204)

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(respond)
        ) as client:
            attempted = await deliver_next_alert(
                self.conn,
                client,
                "https://webhook.test/alerts",
                bearer_token="test-token",
            )

        self.assertTrue(attempted)
        self.assertEqual(len(captured), 1)
        self.assertEqual(
            captured[0].headers["Idempotency-Key"], "siem-alert-1"
        )
        self.assertEqual(
            captured[0].headers["Authorization"], "Bearer test-token"
        )
        payload = json.loads(captured[0].content)
        self.assertEqual(payload["rule_id"], "RULE-WEBHOOK")
        self.assertEqual(
            await get_alert_delivery_stats(self.conn),
            {"pending": 0, "delivered": 1},
        )

    async def test_failed_delivery_is_persisted_and_retried_after_backoff(self):
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(503)
            )
        ) as client:
            attempted = await deliver_next_alert(
                self.conn, client, "https://webhook.test/alerts"
            )

        self.assertTrue(attempted)
        async with self.conn.execute(
            """
            SELECT attempt_count, next_attempt_at, lease_until, last_error
            FROM alert_outbox
            """
        ) as cursor:
            attempt_count, next_attempt_at, lease_until, last_error = (
                await cursor.fetchone()
            )
        self.assertEqual(attempt_count, 1)
        self.assertIsNone(lease_until)
        self.assertEqual(last_error, "HTTP 503")

        retry_at = datetime.fromisoformat(next_attempt_at)
        self.assertIsNone(
            await claim_alert_delivery(
                self.conn, now=retry_at - timedelta(microseconds=1)
            )
        )
        retry = await claim_alert_delivery(
            self.conn, now=retry_at + timedelta(microseconds=1)
        )
        self.assertEqual(retry["attempt_count"], 2)

    async def test_only_one_worker_can_claim_a_delivery(self):
        second_conn = await init_db(self.db_path)
        try:
            now = datetime.now(timezone.utc)
            claims = await asyncio.gather(
                claim_alert_delivery(self.conn, now=now),
                claim_alert_delivery(second_conn, now=now),
            )
            self.assertEqual(sum(claim is not None for claim in claims), 1)
        finally:
            await second_conn.close()

    def test_webhook_url_must_be_absolute_http_or_https(self):
        self.assertIsNone(validate_webhook_url(None))
        with self.assertRaises(ValueError):
            validate_webhook_url("file:///tmp/alerts")
        with self.assertRaises(ValueError):
            validate_webhook_url("https://user:pass@webhook.test/alerts")

    @staticmethod
    def make_record():
        now = datetime.now(timezone.utc).isoformat()
        return {
            "received_at": now,
            "host": "webhook-test",
            "source": "auth.log",
            "severity": "info",
            "payload": {
                "source": "auth.log",
                "raw_msg": "Failed password from 192.0.2.90",
                "event_type": "auth_failure",
                "service": "ssh",
                "src_ip": "192.0.2.90",
            },
        }


if __name__ == "__main__":
    unittest.main()
