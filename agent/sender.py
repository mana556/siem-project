import ipaddress
import json
import random
import ssl
import threading
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from typing import Optional


class Sender(threading.Thread):
    """Sends spooled lines to the Host. A line is deleted only after a 200/202."""

    def __init__(
        self,
        spool,
        agent_id: str,
        url: str,
        batch_size: int = 50,
        backoff_min: float = 1,
        backoff_max: float = 30,
        timeout: float = 5,
        auth_token: Optional[str] = None,
        tls_ca_file: Optional[str] = None,
    ):
        super().__init__(daemon=True)
        parsed_url = urlsplit(url)
        scheme = parsed_url.scheme.lower()
        if scheme not in ("http", "https") or not parsed_url.hostname:
            raise ValueError("host_url must be an HTTP or HTTPS URL with a hostname")
        if tls_ca_file and scheme != "https":
            raise ValueError("tls_ca_file can only be used with an HTTPS host_url")
        if scheme == "http":
            try:
                is_loopback = ipaddress.ip_address(parsed_url.hostname).is_loopback
            except ValueError:
                is_loopback = parsed_url.hostname.lower() == "localhost"
            if not is_loopback:
                raise ValueError("Remote host_url values must use HTTPS")
        self.spool = spool
        self.agent_id = agent_id
        self.url = url
        self.batch_size = batch_size
        self.backoff_min = backoff_min
        self.backoff_max = backoff_max
        self.timeout = timeout
        self.auth_token = auth_token
        self.ssl_context = None
        if scheme == "https":
            self.ssl_context = ssl.create_default_context()
            if tls_ca_file:
                self.ssl_context.load_verify_locations(cafile=tls_ca_file)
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
        """Returns 'ok', 'retry', 'auth', 'tls', or 'reject'."""
        data = json.dumps(event).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        req = urllib.request.Request(
            self.url, data=data, method="POST",
            headers=headers)
        try:
            with urllib.request.urlopen(
                req,
                timeout=self.timeout,
                context=self.ssl_context,
            ) as resp:
                return "ok" if resp.status in (200, 202) else "retry"
        except urllib.error.HTTPError as e:            # the Host answered with an error code
            if e.code in (401, 403):
                return "auth"
            if 400 <= e.code < 500 and e.code not in (408, 429):
                return "reject"
            return "retry"
        except urllib.error.URLError as e:
            return "tls" if isinstance(e.reason, ssl.SSLError) else "retry"
        except ssl.SSLError:
            return "tls"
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
                elif problem == "auth":
                    print("[sender] ERROR: Receiver rejected authentication; check "
                          "SIEM_INGEST_TOKEN. Line kept.", flush=True)
                    delay = self.backoff_max
                elif problem == "tls":
                    print("[sender] ERROR: HTTPS certificate verification failed; check "
                          "host_url and tls_ca_file. Line kept.", flush=True)
                    delay = self.backoff_max
                wait = delay + random.uniform(0, delay * 0.25)
                print(f"[sender] Host problem ({problem}): retry in {wait:.1f}s, "
                      f"{self.spool.pending_count()} lines waiting", flush=True)
                self.stop_event.wait(wait)
                delay = min(delay * 2, self.backoff_max)