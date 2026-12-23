import os
import tempfile
import unittest
from unittest.mock import patch

from spool import Spool
from windows_event_collector import WindowsEventCollector


class WindowsEventCollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.spool_path = os.path.join(self.temp_dir.name, "agent.db")
        self.spool = Spool(self.spool_path)

    def tearDown(self):
        self.spool.db.close()
        self.temp_dir.cleanup()

    def test_first_poll_starts_at_latest_record(self):
        collector = WindowsEventCollector("System", self.spool)
        with patch(
            "windows_event_collector._query_events",
            return_value={
                "latest_record_id": 42,
                "reset": False,
                "events": [],
            },
        ):
            collector._poll_once()

        self.assertEqual(
            self.spool.get_checkpoint("windows-eventlog:System"), 42
        )
        self.assertEqual(self.spool.pending_count(), 0)

    def test_event_and_record_checkpoint_are_spooled_together(self):
        checkpoint = "windows-eventlog:Security"
        self.spool.set_checkpoint(checkpoint, 10)
        collector = WindowsEventCollector("Security", self.spool)
        event = {
            "record_id": 11,
            "event_id": 4625,
            "time_created_utc": "2026-12-23T22:00:00Z",
            "provider": "Microsoft-Windows-Security-Auditing",
            "message": "An account failed to log on.",
        }

        with patch(
            "windows_event_collector._query_events",
            return_value={
                "latest_record_id": 11,
                "reset": False,
                "events": [event],
            },
        ):
            collector._poll_once()

        rows = self.spool.next_batch(1)
        self.assertEqual(rows[0]["source"], "windows")
        self.assertIn("event_id=4625", rows[0]["raw_msg"])
        self.assertEqual(rows[0]["ts_utc"], event["time_created_utc"])
        self.assertEqual(self.spool.get_checkpoint(checkpoint), 11)

        self.spool.db.close()
        self.spool = Spool(self.spool_path)
        self.assertEqual(self.spool.get_checkpoint(checkpoint), 11)
        self.assertEqual(self.spool.next_batch(1)[0]["raw_msg"], rows[0]["raw_msg"])

    def test_rejects_unselected_event_log_channels(self):
        with self.assertRaises(ValueError):
            WindowsEventCollector("Setup", self.spool)


if __name__ == "__main__":
    unittest.main()
