import asyncio
import contextlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import receiver.app as receiver_app
from receiver.db import get_alerts, init_db, insert_batch
from receiver.detection import load_rules, normalize_event


class EventNormalizationTests(unittest.TestCase):
    def test_loads_repository_rules(self):
        self.assertEqual(len(load_rules()), 10)

    def test_normalizes_failed_ssh_authentication(self):
        event = normalize_event(
            {
                "src_ip": "192.0.2.10",
                "raw_msg": (
                    "sshd-session[123]: Failed password for test "
                    "from 192.0.2.10 port 3456 ssh2"
                ),
            },
            "auth.log",
        )

        self.assertEqual(event["event_type"], "auth_failure")
        self.assertEqual(event["service"], "ssh")
        self.assertEqual(event["source_ip"], "192.0.2.10")

    def test_normalizes_apache_access_line(self):
        event = normalize_event(
            {
                "src_ip": "192.0.2.20",
                "raw_msg": (
                    '192.0.2.20 - - [24/Dec/2026:00:00:00 +0100] '
                    '"GET /.env HTTP/1.1" 404 123 "-" "Nikto/2.5.0"'
                ),
            },
            "web",
        )

        self.assertEqual(event["event_type"], "http_request")
        self.assertEqual(event["method"], "GET")
        self.assertEqual(event["path"], "/.env")
        self.assertEqual(event["status_code"], 404)
        self.assertEqual(event["user_agent"], "Nikto/2.5.0")

    def test_normalizes_nginx_combined_access_line(self):
        event = normalize_event(
            {
                "source": "nginx",
                "raw_msg": (
                    '192.0.2.30 - - [24/Dec/2026:00:00:00 +0100] '
                    '"POST /login HTTP/1.1" 401 12 "-" "curl/8.0"'
                ),
            }
        )

        self.assertEqual(event["event_type"], "http_request")
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["path"], "/login")
        self.assertEqual(event["status_code"], 401)

    def test_normalizes_failed_sudo_authentication_but_not_success(self):
        failed = normalize_event(
            {
                "raw_msg": (
                    "sudo: pam_unix(sudo:auth): authentication failure; "
                    "logname=alice uid=1000 euid=0 tty=/dev/pts/0 user=root"
                )
            },
            "auth.log",
        )
        successful_session = normalize_event(
            {
                "raw_msg": (
                    "sudo: pam_unix(sudo:session): session opened for user root"
                )
            },
            "auth.log",
        )

        self.assertEqual(failed["event_type"], "auth_failure")
        self.assertEqual(failed["service"], "sudo")
        self.assertIsNone(successful_session)

    def test_normalizes_windows_failed_logon_and_source_address(self):
        event = normalize_event(
            {
                "raw_msg": (
                    "Windows Event Log channel=Security event_id=4625 "
                    "record_id=51 provider=Microsoft-Windows-Security-Auditing "
                    "An account failed to log on.\n"
                    "Source Network Address: 192.0.2.40"
                )
            },
            "windows",
        )

        self.assertEqual(event["event_type"], "auth_failure")
        self.assertEqual(event["service"], "windows")
        self.assertEqual(event["source_ip"], "192.0.2.40")


class PersistentAlertTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "events.db"
        self.conn = await init_db(str(self.db_path))

    async def asyncTearDown(self):
        await self.conn.close()
        self.temp_dir.cleanup()

    async def test_threshold_and_dedup_state_survive_receiver_restart(self):
        rules = [
            {
                "id": "RULE-TEST",
                "title": "Test failed logins",
                "severity": "high",
                "mitre_tactic": "TA0006",
                "condition": {
                    "event_type": "auth_failure",
                    "service": "ssh",
                    "threshold": 2,
                    "window_seconds": 60,
                },
            }
        ]
        start = datetime(2026, 12, 24, tzinfo=timezone.utc)
        self.assertEqual(
            await insert_batch(
                self.conn, [self.make_record(start, 1)], rules
            ),
            [],
        )
        first_alerts = await insert_batch(
            self.conn, [self.make_record(start + timedelta(seconds=1), 2)], rules
        )
        self.assertEqual(len(first_alerts), 1)

        await self.conn.close()
        self.conn = await init_db(str(self.db_path))

        suppressed = await insert_batch(
            self.conn, [self.make_record(start + timedelta(seconds=2), 3)], rules
        )
        self.assertEqual(suppressed, [])

        after_window = await insert_batch(
            self.conn, [self.make_record(start + timedelta(seconds=61), 4)], rules
        )
        self.assertEqual(len(after_window), 1)
        stored_alerts = await get_alerts(self.conn)
        self.assertEqual(len(stored_alerts), 2)

    async def test_sudo_and_windows_bruteforce_rules_create_live_alerts(self):
        start = datetime(2026, 12, 24, tzinfo=timezone.utc)
        batch = []
        for seq in range(1, 11):
            received_at = start + timedelta(seconds=seq)
            batch.extend(
                [
                    self.make_parser_record(
                        seq,
                        received_at,
                        "auth.log",
                        (
                            "sudo: pam_unix(sudo:auth): authentication failure; "
                            "rhost="
                        ),
                    ),
                    self.make_parser_record(
                        seq + 10,
                        received_at,
                        "windows",
                        (
                            "Windows Event Log channel=Security event_id=4625 "
                            "An account failed to log on. "
                            "Source Network Address: -"
                        ),
                    ),
                ]
            )

        alerts = await insert_batch(self.conn, batch, load_rules())

        self.assertEqual(
            {alert["rule_id"] for alert in alerts},
            {"RULE-009", "RULE-010"},
        )
        self.assertTrue(all(alert["src_ip"] == "unknown" for alert in alerts))
        self.assertTrue(
            all("grouped by agent_id=parser-rule-test" in alert["detail"] for alert in alerts)
        )

    @staticmethod
    def make_record(received_at, seq):
        return {
            "received_at": received_at.isoformat(),
            "host": "rule-test",
            "source": "auth.log",
            "severity": "info",
            "payload": {
                "agent_id": "rule-test",
                "seq": seq,
                "ts_utc": received_at.isoformat(),
                "source": "auth.log",
                "raw_msg": "Failed password from 192.0.2.55",
                "event_type": "auth_failure",
                "service": "ssh",
                "source_ip": "192.0.2.55",
                "src_ip": "192.0.2.55",
            },
        }

    @staticmethod
    def make_parser_record(seq, received_at, source, raw_msg):
        return {
            "received_at": received_at.isoformat(),
            "host": "parser-rule-test",
            "source": source,
            "severity": "info",
            "payload": {
                "agent_id": "parser-rule-test",
                "seq": seq,
                "ts_utc": received_at.isoformat(),
                "source": source,
                "raw_msg": raw_msg,
            },
        }


class LiveIngestTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.conn = await init_db(str(Path(self.temp_dir.name) / "events.db"))
        self.queue = asyncio.Queue()
        self.queue_patch = patch.object(receiver_app, "event_queue", self.queue)
        self.queue_patch.start()
        rules = [
            {
                "id": "RULE-LIVE",
                "title": "Live SSH test",
                "severity": "high",
                "mitre_tactic": "TA0006",
                "condition": {
                    "event_type": "auth_failure",
                    "service": "ssh",
                    "threshold": 1,
                    "window_seconds": 60,
                },
            }
        ]
        self.writer = asyncio.create_task(receiver_app.db_writer(self.conn, rules))

    async def asyncTearDown(self):
        await self.queue.join()
        self.writer.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self.writer
        self.queue_patch.stop()
        await self.conn.close()
        self.temp_dir.cleanup()

    async def test_ingest_preserves_rule_fields_and_creates_live_alert(self):
        payload = {
            "agent_id": "live-ingest-test",
            "seq": 1,
            "ts_utc": "2026-12-24T00:00:00Z",
            "source": "auth.log",
            "raw_msg": "Failed password from 192.0.2.10",
            "event_type": "auth_failure",
            "service": "ssh",
            "source_ip": "192.0.2.10",
        }

        response = await receiver_app.ingest(
            receiver_app.EventIn(payload=payload)
        )

        self.assertEqual(response["status"], "persisted")
        alerts = await get_alerts(self.conn)
        self.assertEqual([alert["rule_id"] for alert in alerts], ["RULE-LIVE"])
        async with self.conn.execute("SELECT payload FROM events") as cursor:
            stored_payload = (await cursor.fetchone())[0]
        self.assertIn('"event_type": "auth_failure"', stored_payload)


if __name__ == "__main__":
    unittest.main()
