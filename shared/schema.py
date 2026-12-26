"""Shared event contract for SIEM-Lite.
Every agent sends events in this format and the receiver validates them."""
import ipaddress
import math
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Optional

REQUIRED_FIELDS = ["agent_id", "seq", "ts_utc", "source", "raw_msg"]
OPTIONAL_FIELDS = ["src_ip", "geo_country", "geo_city", "geo_lat", "geo_lon"]
ALLOWED_SOURCES = {
    "auth.log",
    "syslog",
    "web",
    "windows",
    "app",
    "apache2",
    "apache_access",
    "nginx",
}


@dataclass
class Event:
    agent_id: str
    seq: int
    ts_utc: str
    source: str
    raw_msg: str
    src_ip: Optional[str] = None
    geo_country: Optional[str] = None
    geo_city: Optional[str] = None
    geo_lat: Optional[float] = None
    geo_lon: Optional[float] = None

    def to_dict(self) -> dict:
        data = asdict(self)
        return {
            key: value
            for key, value in data.items()
            if key not in OPTIONAL_FIELDS or value is not None
        }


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

    for field in ("src_ip", "geo_country", "geo_city"):
        value = data.get(field)
        if value is not None and not isinstance(value, str):
            raise ValueError(f"{field} must be a string or null")

    if data.get("src_ip") is not None:
        try:
            ipaddress.ip_address(data["src_ip"])
        except ValueError as exc:
            raise ValueError("src_ip must be a valid IP address") from exc

    coordinates = {"geo_lat": (-90.0, 90.0), "geo_lon": (-180.0, 180.0)}
    coordinate_values = {}
    for field, (minimum, maximum) in coordinates.items():
        value = data.get(field)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{field} must be a number or null")
        try:
            value = float(value)
        except OverflowError as exc:
            raise ValueError(
                f"{field} must be between {minimum:g} and {maximum:g}"
            ) from exc
        if not math.isfinite(value) or not minimum <= value <= maximum:
            raise ValueError(f"{field} must be between {minimum:g} and {maximum:g}")
        coordinate_values[field] = value

    event_data = {key: data[key] for key in REQUIRED_FIELDS}
    for field in OPTIONAL_FIELDS:
        if field in data:
            event_data[field] = coordinate_values.get(field, data[field])
    return Event(**event_data)