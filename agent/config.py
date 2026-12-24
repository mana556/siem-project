import json
import os
import socket

BASE = os.path.dirname(os.path.abspath(__file__))

DEFAULTS = {
    "agent_id": socket.gethostname(),
    "host_url": "http://127.0.0.1:8000/ingest",
    "sources": [{"name": "auth.log", "path": "test_logs/auth.log"}],
    "windows_event_channels": (
        ["Security", "System", "Application"] if os.name == "nt" else []
    ),
    "state_db": "agent_state.db",
    "batch_size": 50,
    "backoff_min": 1,
    "backoff_max": 30,
    "request_timeout": 5,
    "tls_ca_file": None,
}


def _abs(p):
    """Relative paths are relative to the agent/ folder."""
    return p if os.path.isabs(p) else os.path.join(BASE, p)


def load():
    cfg = dict(DEFAULTS)
    path = os.path.join(BASE, "config.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            cfg.update(json.load(f))
    cfg["ingest_token"] = os.environ.get("SIEM_INGEST_TOKEN")
    cfg["state_db"] = _abs(cfg["state_db"])
    if cfg["tls_ca_file"]:
        cfg["tls_ca_file"] = _abs(cfg["tls_ca_file"])
    cfg["sources"] = [dict(s, path=_abs(s["path"])) for s in cfg["sources"]]
    return cfg