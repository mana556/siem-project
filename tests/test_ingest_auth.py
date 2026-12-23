import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from agent import config as agent_config
from agent.sender import Sender
from receiver import app as receiver_app


class IngestAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.original_token = receiver_app.INGEST_TOKEN
        self.client = TestClient(receiver_app.app)

    def tearDown(self):
        receiver_app.INGEST_TOKEN = self.original_token
        while not receiver_app.event_queue.empty():
            receiver_app.event_queue.get_nowait()
            receiver_app.event_queue.task_done()

    def _post_event(self, headers=None):
        return self.client.post(
            "/ingest",
            headers=headers,
            json={
                "host": "test-agent",
                "source": "auth.log",
                "severity": "info",
                "payload": {
                    "agent_id": "test-agent",
                    "seq": 1,
                    "ts_utc": "2026-12-23T00:00:00Z",
                    "source": "auth.log",
                    "raw_msg": "test event",
                },
            },
        )

    def test_ingest_fails_closed_when_token_is_not_configured(self):
        receiver_app.INGEST_TOKEN = None

        response = self._post_event()

        self.assertEqual(response.status_code, 503)

    def test_ingest_rejects_missing_or_invalid_bearer_token(self):
        receiver_app.INGEST_TOKEN = "shared-test-secret"

        missing = self._post_event()
        invalid = self._post_event(
            headers={"Authorization": "Bearer wrong-secret"}
        )

        self.assertEqual(missing.status_code, 401)
        self.assertEqual(invalid.status_code, 401)
        self.assertEqual(missing.headers["www-authenticate"], "Bearer")

    def test_ingest_accepts_the_configured_bearer_token(self):
        receiver_app.INGEST_TOKEN = "shared-test-secret"

        response = self._post_event(
            headers={"Authorization": "Bearer shared-test-secret"}
        )

        self.assertEqual(response.status_code, 202)

    def test_sender_adds_bearer_token_to_request(self):
        sender = Sender(
            spool=None,
            agent_id="test-agent",
            url="http://127.0.0.1:8766/ingest",
            auth_token="shared-test-secret",
        )
        response = unittest.mock.MagicMock()
        response.status = 202
        response.__enter__.return_value = response

        with patch("agent.sender.urllib.request.urlopen", return_value=response) as urlopen:
            result = sender._post({"payload": {"seq": 1}})

        request = urlopen.call_args.args[0]
        self.assertEqual(result, "ok")
        self.assertEqual(
            request.get_header("Authorization"),
            "Bearer shared-test-secret",
        )

    def test_agent_config_reads_token_from_environment(self):
        with patch.dict(os.environ, {"SIEM_INGEST_TOKEN": "shared-test-secret"}):
            config = agent_config.load()

        self.assertEqual(config["ingest_token"], "shared-test-secret")
