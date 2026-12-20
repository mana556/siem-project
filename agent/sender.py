import json
import random
import threading
import urllib.error
import urllib.request


class Sender(threading.Thread):
    """Sends spooled lines to the Host. A line is deleted only after a 200/202."""

    def __init__(self, spool, agent_id, url, batch_size=50,
                 backoff_min=1, backoff_max=30, timeout=5):
        super().__init__(daemon=True)
        self.spool = spool
        self.agent_id = agent_id
        self.url = url
        self.batch_size = batch_size
        self.backoff_min = backoff_min
        self.backoff_max = backoff_max
        self.timeout = timeout
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def _build_event(self, row):
        """The format Amine's receiver accepts: host/source/severity/payload."""
        return {
            "host": self.agent_id,
            "source": row["source"],
            "severity": "info",
            "payload": {
                "agent_id": self.agent_id,
                "seq": row["seq"],
                "ts_utc": row["ts_utc"],
                "source": row["source"],
                "raw_msg": row["raw_msg"],
            },
        }

    def _post(self, event):
        """Returns 'ok', 'retry' (Host problem) or 'reject' (our format is wrong)."""
        data = json.dumps(event).encode("utf-8")
        req = urllib.request.Request(
            self.url, data=data, method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return "ok" if resp.status in (200, 202) else "retry"
        except urllib.error.HTTPError as e:            # the Host answered with an error code
            if 400 <= e.code < 500 and e.code not in (408, 429):
                return "reject"
            return "retry"
        except OSError:                                # refused, unreachable, timeout...
            return "retry"

    def run(self):
        delay = self.backoff_min
        while not self.stop_event.is_set():
            batch = self.spool.next_batch(self.batch_size)
            if not batch:
                self.stop_event.wait(0.5)              # nothing to send
                continue

            acked = []
            problem = None
            for row in batch:                          # oldest first
                result = self._post(self._build_event(row))
                if result == "ok":
                    acked.append(row["seq"])
                else:
                    problem = result
                    break                              # keep the order: stop at first failure

            if acked:
                self.spool.ack(acked)                  # cross out only what the Host confirmed
                delay = self.backoff_min               # success: reset the waiting time

            if problem:
                if problem == "reject":
                    print("[sender] ERROR: Host rejected the format (4xx). Line kept.", flush=True)
                    delay = self.backoff_max
                wait = delay + random.uniform(0, delay * 0.25)
                print(f"[sender] Host problem ({problem}): retry in {wait:.1f}s, "
                      f"{self.spool.pending_count()} lines waiting", flush=True)
                self.stop_event.wait(wait)
                delay = min(delay * 2, self.backoff_max)