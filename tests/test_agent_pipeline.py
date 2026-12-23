import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from agent.collectors import Collector
from agent.sender import Sender
from agent.spool import Spool


class AgentPipelineTests(unittest.TestCase):
    def test_collector_sends_authenticated_event_and_acks_spool_row(self):
        token = "pipeline-test-secret"
        received = []
        request_seen = threading.Event()

        class ReceiverStub(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                received.append(
                    (self.headers.get("Authorization"), json.loads(body))
                )
                self.send_response(
                    202
                    if self.headers.get("Authorization") == f"Bearer {token}"
                    else 401
                )
                self.end_headers()
                request_seen.set()

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as directory:
            log_path = os.path.join(directory, "auth.log")
            with open(log_path, "w", encoding="utf-8") as log_file:
                log_file.write("agent pipeline smoke test\n")

            spool = Spool(os.path.join(directory, "agent.db"))
            server = HTTPServer(("127.0.0.1", 0), ReceiverStub)
            server_thread = threading.Thread(
                target=server.serve_forever,
                daemon=True,
            )
            collector = Collector(
                "auth.log",
                log_path,
                spool,
                from_start=True,
                poll=0.01,
            )
            sender = Sender(
                spool,
                "test-agent",
                f"http://127.0.0.1:{server.server_port}/ingest",
                backoff_min=0.01,
                backoff_max=0.05,
                timeout=1,
                auth_token=token,
            )

            try:
                server_thread.start()
                collector.start()
                sender.start()

                self.assertTrue(request_seen.wait(5), "agent did not send an event")
                self.assertEqual(len(received), 1)
                authorization, event = received[0]
                self.assertEqual(authorization, f"Bearer {token}")
                self.assertEqual(event["payload"]["agent_id"], "test-agent")
                self.assertEqual(event["payload"]["seq"], 1)
                self.assertEqual(
                    event["payload"]["raw_msg"],
                    "agent pipeline smoke test",
                )

                deadline = time.monotonic() + 2
                while spool.pending_count() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(spool.pending_count(), 0)
            finally:
                collector.stop()
                sender.stop()
                collector.join(timeout=2)
                sender.join(timeout=2)
                server.shutdown()
                server.server_close()
                server_thread.join(timeout=2)
                spool.db.close()


if __name__ == "__main__":
    unittest.main()
