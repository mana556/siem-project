"""Shared event contract for SIEM-Lite.
Every agent sends events in this format and the receiver validates them."""
from dataclasses import dataclass, asdict
from datetime import datetime

REQUIRED_FIELDS = ["agent_id", "seq", "ts_utc", "source", "raw_msg"]
ALLOWED_SOURCES = {"auth.log", "syslog", "web", "windows", "app", "apache2", "apache_access"}


@dataclass
class Event:
    agent_id: str
    seq: int
    ts_utc: str
    source: str
    raw_msg: str

    def to_dict(self) -> dict:
        return asdict(self)


def validate(data: dict) -> Event:
    """Return an Event if data is valid, otherwise raise ValueError."""
    if not isinstance(data, dict):
        raise ValueError("event must be a JSON object")

    for key in REQUIRED_FIELDS:
        if key not in data:
            raise ValueError(f"missing field: {key}")

    if not isinstance(data["agent_id"], str) or not data["agent_id"]:
        raise ValueError("agent_id must be a non-empty string")

    if isinstance(data["seq"], bool) or not isinstance(data["seq"], int) or data["seq"] < 0:
        raise ValueError("seq must be a non-negative integer")

    try:
        datetime.fromisoformat(str(data["ts_utc"]).replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("ts_utc must be an ISO 8601 UTC timestamp, e.g. 2026-12-21T14:03:22Z")

    if not isinstance(data["source"], str) or data["source"] not in ALLOWED_SOURCES:
        raise ValueError(f"unknown source: {data['source']}")

    if not isinstance(data["raw_msg"], str):
        raise ValueError("raw_msg must be a string")

    return Event(**{k: data[k] for k in REQUIRED_FIELDS})