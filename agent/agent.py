import os
import time

import config
from collectors import Collector
from sender import Sender
from spool import Spool
from windows_event_collector import SUPPORTED_CHANNELS, WindowsEventCollector


def main():
    cfg = config.load()
    spool = Spool(cfg["state_db"])

    collectors = [
        Collector(s["name"], s["path"], spool, from_start=s.get("from_start", False))
        for s in cfg["sources"]
    ]
    windows_event_channels = cfg.get("windows_event_channels", [])
    if not isinstance(windows_event_channels, list):
        raise ValueError("windows_event_channels must be a list")
    if any(not isinstance(channel, str) for channel in windows_event_channels):
        raise ValueError("Windows Event Log channel names must be strings")
    if os.name == "nt":
        unsupported = set(windows_event_channels) - SUPPORTED_CHANNELS
        if unsupported:
            raise ValueError(
                "Unsupported Windows Event Log channel(s): "
                + ", ".join(sorted(unsupported))
            )
        collectors.extend(
            WindowsEventCollector(channel, spool)
            for channel in dict.fromkeys(windows_event_channels)
        )
    elif windows_event_channels:
        print(
            "[agent] Windows Event Log channels are skipped on this non-Windows host",
            flush=True,
        )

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
    if os.name == "nt":
        for channel in dict.fromkeys(windows_event_channels):
            print(f"[agent] watching Windows Event Log: {channel}", flush=True)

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