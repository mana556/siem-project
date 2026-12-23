"""Enrichment: GeoIP lookup and alert deduplication."""
import ipaddress
import os
import re
import threading
import time
from pathlib import Path

try:
    import geoip2.database
    HAS_GEOIP = True
except ImportError:
    HAS_GEOIP = False

DEFAULT_GEOIP_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "GeoLite2-City.mmdb"
GEOIP_DB_PATH = Path(os.environ.get("SIEM_GEOIP_DB_PATH", str(DEFAULT_GEOIP_DB_PATH)))
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")

_reader = None


def _get_reader():
    """Open the GeoIP database once, only if the library and file exist."""
    global _reader
    if _reader is None and HAS_GEOIP and GEOIP_DB_PATH.exists():
        _reader = geoip2.database.Reader(str(GEOIP_DB_PATH))
    return _reader


def extract_ip(text):
    """Return the first valid IPv4 address found in a text, or None."""
    for candidate in IPV4_RE.findall(text or ""):
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            continue
    return None


def lookup_ip(ip):
    """Return geo fields for an IP. Never raises."""
    empty = {"geo_country": "unknown", "geo_city": None, "geo_lat": None, "geo_lon": None}
    if not ip:
        return empty
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return empty
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr in TAILSCALE_NET:
        return {**empty, "geo_country": "private"}
    reader = _get_reader()
    if reader is None:
        return empty
    try:
        r = reader.city(ip)
        return {
            "geo_country": r.country.iso_code or "unknown",
            "geo_city": r.city.name,
            "geo_lat": r.location.latitude,
            "geo_lon": r.location.longitude,
        }
    except Exception:
        return empty


def enrich_event(event):
    """Add src_ip (if missing) and geo fields to a normalized event dict."""
    ip = event.get("src_ip") or extract_ip(event.get("raw_msg", ""))
    event["src_ip"] = ip
    event.update(lookup_ip(ip))
    return event


class AlertDeduplicator:
    """Suppress repeated alerts with the same rule and source IP inside a time window."""

    def __init__(self, window_seconds=60):
        self.window = window_seconds
        self._seen = {}
        self._lock = threading.Lock()

    def is_duplicate(self, alert, now=None):
        now = time.time() if now is None else now
        key = (alert.get("rule_id"), alert.get("src_ip"))
        with self._lock:
            self._seen = {k: t for k, t in self._seen.items() if now - t < self.window}
            if key in self._seen:
                return True
            self._seen[key] = now
            return False