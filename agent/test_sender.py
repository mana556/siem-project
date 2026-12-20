import json
import os
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from spool import Spool
from sender import Sender

received = []
state = {"fail": 3}                          # the first 3 requests get "503"


class FakeHost(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if state["fail"] > 0:
            state["fail"] -= 1
            self.send_response(503)
            self.end_headers()
            return
        received.append(json.loads(body)["payload"]["seq"])
        self.send_response(202)
        self.end_headers()
        self.wfile.write(b'{"status":"queued"}')

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", 8765), FakeHost)
threading.Thread(target=server.serve_forever, daemon=True).start()

spool = Spool(os.path.join(tempfile.mkdtemp(), "state.db"))
for i in range(5):
    spool.add("auth", f"line {i}", "x.log", 1, i)

s = Sender(spool, "test-agent", "http://127.0.0.1:8765/ingest", backoff_min=0.2, backoff_max=1)
s.start()
time.sleep(5)
s.stop()
s.join()
server.shutdown()

print("received seqs:", received)             # expect [1, 2, 3, 4, 5]
print("pending:", spool.pending_count())      # expect 0