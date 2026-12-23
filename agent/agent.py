import time

import config
from collectors import Collector
from sender import Sender
from spool import Spool


def main():
    cfg = config.load()
    spool = Spool(cfg["state_db"])

    collectors = [
        Collector(s["name"], s["path"], spool, from_start=s.get("from_start", False))
        for s in cfg["sources"]
    ]
    sender = Sender(
        spool, cfg["agent_id"], cfg["host_url"],
        batch_size=cfg["batch_size"],
        backoff_min=cfg["backoff_min"],
        backoff_max=cfg["backoff_max"],
        timeout=cfg["request_timeout"],
        auth_token=cfg["ingest_token"],
        tls_ca_file=cfg["tls_ca_file"],
    )

    for c in collectors:
        c.start()
    sender.start()

    print(f"[agent] {cfg['agent_id']} started, sending to {cfg['host_url']}", flush=True)
    for s in cfg["sources"]:
        print(f"[agent] watching {s['name']}: {s['path']}", flush=True)

    try:
        while True:
            time.sleep(10)
            print(f"[agent] lines waiting in spool: {spool.pending_count()}", flush=True)
    except KeyboardInterrupt:
        print("[agent] stopping...", flush=True)
    finally:
        for c in collectors:
            c.stop()
        sender.stop()
        for c in collectors:
            c.join(timeout=2)
        sender.join(timeout=2)


if __name__ == "__main__":
    main()